/* The LibVMI Library is an introspection library that simplifies access to
 * memory in a target virtual machine or in a file containing a dump of
 * a system's physical memory.  LibVMI is based on the XenAccess Library.
 *
 * Copyright 2012, 2026 VMITools Project
 *
 * Author: Bryan D. Payne (bdpayne@acm.org)
 *
 * This file is part of LibVMI.
 *
 * LibVMI is free software: you can redistribute it and/or modify it under
 * the terms of the GNU Lesser General Public License as published by the
 * Free Software Foundation, either version 3 of the License, or (at your
 * option) any later version.
 *
 * LibVMI is distributed in the hope that it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE.  See the GNU Lesser General Public
 * License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with LibVMI.  If not, see <http://www.gnu.org/licenses/>.
 */

#include <stdlib.h>
#include <string.h>
#include <libvmi/libvmi.h>
#include <config.h>
#include <glib.h>
#include <libvmi/cache.h>
#include "check_tests.h"
#include "test_helpers.h"

#define RAM_SIZE (64 * 1024)
#define PML4_PA  0x1000
#define PDPT_PA  0x2000
#define PD_PA    0x3000
#define PT_PA    0x4000
#define DATA_PA1 0x5000
#define DATA_PA2 0x6000
#define TEST_VA  0x400000ULL

static void setup_ram_and_vmi(uint8_t **ram, vmi_instance_t *vmi)
{
    *ram = g_malloc0(RAM_SIZE);
    map_ia32e_4kb(*ram, PML4_PA, PDPT_PA, PD_PA, PT_PA, TEST_VA, DATA_PA1);
    map_ia32e_4kb(*ram, PML4_PA, PDPT_PA, PD_PA, PT_PA, TEST_VA + 0x1000, DATA_PA2);
    *vmi = make_mock_vmi(*ram, RAM_SIZE, VMI_PM_IA32E, VMI_OS_LINUX);
    (*vmi)->kpgd = PML4_PA;
}

START_TEST(test_write_safety_checks)
{
    uint8_t *ram = NULL;
    vmi_instance_t vmi = NULL;
    setup_ram_and_vmi(&ram, &vmi);
    uint8_t buf[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    size_t written = 99;
    ACCESS_CONTEXT(ctx, .translate_mechanism = VMI_TM_NONE, .addr = DATA_PA1);

    /* NULL vmi */
    ck_assert_int_eq(vmi_write(NULL, &ctx, sizeof(buf), buf, &written), VMI_FAILURE);
    ck_assert_uint_eq(written, 0);

    /* NULL ctx */
    written = 99;
    ck_assert_int_eq(vmi_write(vmi, NULL, sizeof(buf), buf, &written), VMI_FAILURE);
    ck_assert_uint_eq(written, 0);

    /* NULL buf */
    written = 99;
    ck_assert_int_eq(vmi_write(vmi, &ctx, sizeof(buf), NULL, &written), VMI_FAILURE);
    ck_assert_uint_eq(written, 0);

    /* Bad version */
    access_context_t bad_ctx = ctx;
    bad_ctx.version = ACCESS_CONTEXT_VERSION + 1;
    (void)vmi_write(vmi, &bad_ctx, sizeof(buf), buf, &written);
    ck_assert_int_eq(vmi->actx_version_warn_once, 1);

    /* Invalid translate mechanism */
    ACCESS_CONTEXT(bad_tm, .translate_mechanism = 99, .addr = DATA_PA1);
    ck_assert_int_eq(vmi_write(vmi, &bad_tm, sizeof(buf), buf, &written), VMI_FAILURE);

    /* Invalid PID */
    ACCESS_CONTEXT(bad_pid, .translate_mechanism = VMI_TM_PROCESS_PID, .pid = 0xdead, .addr = TEST_VA);
    ck_assert_int_eq(vmi_write(vmi, &bad_pid, sizeof(buf), buf, &written), VMI_FAILURE);

    /* Unknown ksym */
    ACCESS_CONTEXT(bad_sym, .translate_mechanism = VMI_TM_KERNEL_SYMBOL, .ksym = "no_such_sym");
    ck_assert_int_eq(vmi_write(vmi, &bad_sym, sizeof(buf), buf, &written), VMI_FAILURE);

    /* NULL ksym */
    ACCESS_CONTEXT(null_sym, .translate_mechanism = VMI_TM_KERNEL_SYMBOL, .ksym = NULL);
    ck_assert_int_eq(vmi_write(vmi, &null_sym, sizeof(buf), buf, &written), VMI_FAILURE);

    free_mock_vmi(vmi);
    g_free(ram);
}
END_TEST

START_TEST(test_write_pa_va_cross_page)
{
    uint8_t *ram = NULL;
    vmi_instance_t vmi = NULL;
    setup_ram_and_vmi(&ram, &vmi);
    size_t written = 0;

    /* PA single page */
    const char msg[] = "HelloLibVMI";
    ck_assert_int_eq(vmi_write_pa(vmi, DATA_PA1, sizeof(msg), (void *)msg, &written), VMI_SUCCESS);
    ck_assert_uint_eq(written, sizeof(msg));
    ck_assert_mem_eq(ram + DATA_PA1, msg, sizeof(msg));

    /* Cross-page VA write */
    uint8_t cross[16];
    for (int i = 0; i < 16; i++) cross[i] = (uint8_t)(0xA0 + i);
    ACCESS_CONTEXT(va_ctx,
                   .translate_mechanism = VMI_TM_PROCESS_DTB,
                   .pt = PML4_PA,
                   .pm = VMI_PM_IA32E,
                   .addr = TEST_VA + 0xFF8);
    written = 0;
    ck_assert_int_eq(vmi_write(vmi, &va_ctx, sizeof(cross), cross, &written), VMI_SUCCESS);
    ck_assert_uint_eq(written, sizeof(cross));
    ck_assert_mem_eq(ram + DATA_PA1 + 0xFF8, cross, 8);
    ck_assert_mem_eq(ram + DATA_PA2, cross + 8, 8);

    /* Cross-page where second page is unmapped */
    ACCESS_CONTEXT(va_edge,
                   .translate_mechanism = VMI_TM_PROCESS_DTB,
                   .pt = PML4_PA,
                   .pm = VMI_PM_IA32E,
                   .addr = TEST_VA + 0x1FF8);
    written = 0;
    ck_assert_int_eq(vmi_write(vmi, &va_edge, sizeof(cross), cross, &written), VMI_FAILURE);
    ck_assert_uint_eq(written, 8);

    /* Beyond max_physical_address */
    ck_assert_int_eq(vmi_write_pa(vmi, RAM_SIZE + 0x100, 8, cross, &written), VMI_FAILURE);
    ck_assert_uint_eq(written, 0);

    /* Partial write crossing max_physical_address */
    ck_assert_int_eq(vmi_write_pa(vmi, RAM_SIZE - 4, 8, cross, &written), VMI_FAILURE);

    /* Zero count */
    ck_assert_int_eq(vmi_write_pa(vmi, DATA_PA1, 0, cross, &written), VMI_SUCCESS);
    ck_assert_uint_eq(written, 0);

    /* Driver write failure */
    get_mock_state(vmi)->next_write_rc = VMI_FAILURE;
    ck_assert_int_eq(vmi_write_pa(vmi, DATA_PA1, 4, cross, &written), VMI_FAILURE);
    get_mock_state(vmi)->next_write_rc = VMI_SUCCESS;

    /* Kernel symbol write via sym cache */
    sym_cache_set(vmi, 0, 0, "test_sym", TEST_VA);
    ck_assert_int_eq(vmi_write_ksym(vmi, "test_sym", 4, cross, &written), VMI_SUCCESS);
    ck_assert_uint_eq(written, 4);

    /* Typed helpers */
    uint8_t u8 = 0x55;
    uint16_t u16 = 0x1234;
    uint32_t u32 = 0x12345678U;
    uint64_t u64 = 0x1122334455667788ULL;
    ck_assert_int_eq(vmi_write_8_pa(vmi, DATA_PA1, &u8), VMI_SUCCESS);
    ck_assert_int_eq(vmi_write_16_pa(vmi, DATA_PA1, &u16), VMI_SUCCESS);
    ck_assert_int_eq(vmi_write_32_pa(vmi, DATA_PA1, &u32), VMI_SUCCESS);
    ck_assert_int_eq(vmi_write_64_pa(vmi, DATA_PA1, &u64), VMI_SUCCESS);
    ck_assert_int_eq(vmi_write_8_va(vmi, TEST_VA, 0, &u8), VMI_SUCCESS);
    ck_assert_int_eq(vmi_write_16_va(vmi, TEST_VA, 0, &u16), VMI_SUCCESS);
    ck_assert_int_eq(vmi_write_32_va(vmi, TEST_VA, 0, &u32), VMI_SUCCESS);
    ck_assert_int_eq(vmi_write_64_va(vmi, TEST_VA, 0, &u64), VMI_SUCCESS);
    ck_assert_int_eq(vmi_write_8_ksym(vmi, "test_sym", &u8), VMI_SUCCESS);
    ck_assert_int_eq(vmi_write_16_ksym(vmi, "test_sym", &u16), VMI_SUCCESS);
    ck_assert_int_eq(vmi_write_32_ksym(vmi, "test_sym", &u32), VMI_SUCCESS);
    ck_assert_int_eq(vmi_write_64_ksym(vmi, "test_sym", &u64), VMI_SUCCESS);

    /* Explicit PID translation via pid_cache */
    pid_cache_set(vmi, 42, PML4_PA);
    ACCESS_CONTEXT(pid_ctx,
                   .translate_mechanism = VMI_TM_PROCESS_PID,
                   .pid = 42,
                   .pm = VMI_PM_IA32E,
                   .addr = TEST_VA);
    ck_assert_int_eq(vmi_write(vmi, &pid_ctx, 4, cross, &written), VMI_SUCCESS);

    /* KPGD / PID 0 with default pm */
    ACCESS_CONTEXT(kpid_ctx,
                   .translate_mechanism = VMI_TM_PROCESS_PID,
                   .pid = 0,
                   .addr = TEST_VA);
    ck_assert_int_eq(vmi_write(vmi, &kpid_ctx, 4, cross, &written), VMI_SUCCESS);

    /* VMI_TM_NONE with NULL page_mode (pa) */
    ACCESS_CONTEXT(pa_ctx, .translate_mechanism = VMI_TM_NONE, .addr = DATA_PA1 + 0xFF8);
    ck_assert_int_eq(vmi_write(vmi, &pa_ctx, sizeof(cross), cross, &written), VMI_SUCCESS);

    /* Direct write without driver write_ptr */
    vmi->driver.write_ptr = NULL;
    ck_assert_int_eq(vmi_write_pa(vmi, DATA_PA1, 4, cross, &written), VMI_FAILURE);

    free_mock_vmi(vmi);
    g_free(ram);
}
END_TEST

TCase *write_tcase(void)
{
    TCase *tc_write = tcase_create("LibVMI Write");
    tcase_add_test(tc_write, test_write_safety_checks);
    tcase_add_test(tc_write, test_write_pa_va_cross_page);
    return tc_write;
}
