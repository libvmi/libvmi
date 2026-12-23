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

START_TEST(test_vmi_read_ksym_null)
{
    uint8_t buf[8] = {0};
    status_t rc = vmi_read_ksym(NULL, "init_task", sizeof(buf), buf, NULL);
    fail_unless(VMI_FAILURE == rc, "vmi_read_ksym(NULL, ...) must return VMI_FAILURE");
}
END_TEST

START_TEST(test_vmi_read_comprehensive)
{
    uint8_t *ram = g_malloc0(RAM_SIZE);
    map_ia32e_4kb(ram, PML4_PA, PDPT_PA, PD_PA, PT_PA, TEST_VA, DATA_PA1);
    map_ia32e_4kb(ram, PML4_PA, PDPT_PA, PD_PA, PT_PA, TEST_VA + 0x1000, DATA_PA2);
    for (int i = 0; i < 16; i++) {
        ram[DATA_PA1 + 0xFF8 + (i < 8 ? i : 0)] = (uint8_t)(i < 8 ? 0x10 + i : ram[DATA_PA1 + 0xFF8]);
    }
    for (int i = 0; i < 8; i++) ram[DATA_PA1 + 0xFF8 + i] = (uint8_t)(0x10 + i);
    for (int i = 0; i < 8; i++) ram[DATA_PA2 + i] = (uint8_t)(0x20 + i);

    vmi_instance_t vmi = make_mock_vmi(ram, RAM_SIZE, VMI_PM_IA32E, VMI_OS_LINUX);
    vmi->kpgd = PML4_PA;
    sym_cache_set(vmi, 0, 0, "rd_sym", TEST_VA);
    pid_cache_set(vmi, 7, PML4_PA);

    uint8_t buf[16] = {0};
    size_t nread = 99;
    ACCESS_CONTEXT(ctx, .translate_mechanism = VMI_TM_NONE, .addr = DATA_PA1);

    /* Safety checks */
    ck_assert_int_eq(vmi_read(NULL, &ctx, 8, buf, &nread), VMI_FAILURE);
    ck_assert_int_eq(vmi_read(vmi, NULL, 8, buf, &nread), VMI_FAILURE);
    ck_assert_int_eq(vmi_read(vmi, &ctx, 8, NULL, &nread), VMI_FAILURE);
    access_context_t bad = ctx;
    bad.version = 0;
    (void)vmi_read(vmi, &bad, 8, buf, &nread);
    ck_assert_int_eq(vmi->actx_version_warn_once, 1);
    ACCESS_CONTEXT(bad_tm, .translate_mechanism = 99, .addr = DATA_PA1);
    ck_assert_int_eq(vmi_read(vmi, &bad_tm, 8, buf, &nread), VMI_FAILURE);

    /* Zero count */
    ck_assert_int_eq(vmi_read_pa(vmi, DATA_PA1, 0, buf, &nread), VMI_SUCCESS);
    ck_assert_uint_eq(nread, 0);

    /* Cross-page VA read */
    ACCESS_CONTEXT(va_ctx, .translate_mechanism = VMI_TM_PROCESS_DTB, .pt = PML4_PA, .pm = VMI_PM_IA32E, .addr = TEST_VA + 0xFF8);
    ck_assert_int_eq(vmi_read(vmi, &va_ctx, 16, buf, &nread), VMI_SUCCESS);
    ck_assert_uint_eq(nread, 16);
    ck_assert_uint_eq(buf[0], 0x10);
    ck_assert_uint_eq(buf[8], 0x20);

    /* Cross-page into unmapped page */
    ACCESS_CONTEXT(va_edge, .translate_mechanism = VMI_TM_PROCESS_DTB, .pt = PML4_PA, .pm = VMI_PM_IA32E, .addr = TEST_VA + 0x1FF8);
    ck_assert_int_eq(vmi_read(vmi, &va_edge, 16, buf, &nread), VMI_FAILURE);
    ck_assert_uint_eq(nread, 8);

    /* PID read & missing PID */
    ACCESS_CONTEXT(pid_ctx, .translate_mechanism = VMI_TM_PROCESS_PID, .pid = 0, .pm = VMI_PM_IA32E, .addr = TEST_VA + 0xFF8);
    ck_assert_int_eq(vmi_read(vmi, &pid_ctx, 16, buf, &nread), VMI_SUCCESS);
    ACCESS_CONTEXT(pid_bad, .translate_mechanism = VMI_TM_PROCESS_PID, .pid = 999, .addr = TEST_VA);
    ck_assert_int_eq(vmi_read(vmi, &pid_bad, 8, buf, &nread), VMI_FAILURE);

    /* Ksym read & missing/null ksym */
    ck_assert_int_eq(vmi_read_ksym(vmi, "rd_sym", 8, buf, &nread), VMI_SUCCESS);
    ck_assert_int_eq(vmi_read_ksym(vmi, "missing", 8, buf, &nread), VMI_FAILURE);
    ck_assert_int_eq(vmi_read_ksym(vmi, NULL, 8, buf, &nread), VMI_FAILURE);

    /* Beyond RAM */
    ck_assert_int_eq(vmi_read_pa(vmi, RAM_SIZE + 0x100, 8, buf, &nread), VMI_FAILURE);
    ck_assert_int_eq(vmi_read_pa(vmi, RAM_SIZE - 4, 8, buf, &nread), VMI_FAILURE);

    /* Typed read wrappers */
    uint8_t u8;
    uint16_t u16;
    uint32_t u32;
    uint64_t u64;
    ck_assert_int_eq(vmi_read_8_pa(vmi, DATA_PA1, &u8), VMI_SUCCESS);
    ck_assert_int_eq(vmi_read_16_pa(vmi, DATA_PA1, &u16), VMI_SUCCESS);
    ck_assert_int_eq(vmi_read_32_pa(vmi, DATA_PA1, &u32), VMI_SUCCESS);
    ck_assert_int_eq(vmi_read_64_pa(vmi, DATA_PA1, &u64), VMI_SUCCESS);
    ck_assert_int_eq(vmi_read_8_va(vmi, TEST_VA, 0, &u8), VMI_SUCCESS);
    ck_assert_int_eq(vmi_read_16_va(vmi, TEST_VA, 0, &u16), VMI_SUCCESS);
    ck_assert_int_eq(vmi_read_32_va(vmi, TEST_VA, 0, &u32), VMI_SUCCESS);
    ck_assert_int_eq(vmi_read_64_va(vmi, TEST_VA, 0, &u64), VMI_SUCCESS);
    ck_assert_int_eq(vmi_read_8_ksym(vmi, "rd_sym", &u8), VMI_SUCCESS);
    ck_assert_int_eq(vmi_read_16_ksym(vmi, "rd_sym", &u16), VMI_SUCCESS);
    ck_assert_int_eq(vmi_read_32_ksym(vmi, "rd_sym", &u32), VMI_SUCCESS);
    ck_assert_int_eq(vmi_read_64_ksym(vmi, "rd_sym", &u64), VMI_SUCCESS);

    free_mock_vmi(vmi);
    g_free(ram);
}
END_TEST

START_TEST(test_cache_apis)
{
    uint8_t *ram = g_malloc0(RAM_SIZE);
    vmi_instance_t vmi = make_mock_vmi(ram, RAM_SIZE, VMI_PM_IA32E, VMI_OS_LINUX);
    addr_t out = 0;

    vmi_pidcache_add(vmi, 10, 0x1000);
    vmi_pidcache_flush(vmi);

    sym_cache_set(vmi, 0, 0, "foo", 0xdeadbeef);
    sym_cache_get(vmi, 0, 0, "foo", &out);
    ck_assert_uint_eq(out, 0xdeadbeef);
    vmi_symcache_flush(vmi);
    ck_assert_int_eq(sym_cache_get(vmi, 0, 0, "foo", &out), VMI_FAILURE);

    vmi_rvacache_add(vmi, 0, 0, 0x1234, "bar");
    vmi_rvacache_flush(vmi);

    vmi_v2pcache_add(vmi, 0x4000, 0x1000, 0x5000);
    ck_assert_int_eq(v2p_cache_get(vmi, 0x4000, 0x1000, 0, &out), VMI_SUCCESS);
    ck_assert_uint_eq(out, 0x5000);
    vmi_v2pcache_flush(vmi, ~0ULL);
    ck_assert_int_eq(v2p_cache_get(vmi, 0x4000, 0x1000, 0, &out), VMI_FAILURE);

    free_mock_vmi(vmi);
    g_free(ram);
}
END_TEST

TCase *util_tcase(void)
{
    TCase *tc_util = tcase_create("LibVMI Util");
    tcase_add_test(tc_util, test_vmi_read_ksym_null);
    tcase_add_test(tc_util, test_vmi_read_comprehensive);
    tcase_add_test(tc_util, test_cache_apis);
    return tc_util;
}
