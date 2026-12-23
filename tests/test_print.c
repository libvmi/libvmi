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

#include <fcntl.h>
#include <stdlib.h>
#include <stdio.h>
#include <unistd.h>
#include <string.h>
#include <libvmi/libvmi.h>
#include <config.h>
#include <glib.h>
#include <libvmi/cache.h>
#include "check_tests.h"
#include "test_helpers.h"

#define RAM_SIZE (32 * 1024)
#define PML4_PA  0x1000
#define PDPT_PA  0x2000
#define PD_PA    0x3000
#define PT_PA    0x4000
#define DATA_PA  0x5000
#define TEST_VA  0x400000ULL

static void silence_stdout_start(int *saved_fd, int *null_fd)
{
    fflush(stdout);
    *saved_fd = dup(STDOUT_FILENO);
    *null_fd = open("/dev/null", O_WRONLY);
    if (*null_fd >= 0)
        dup2(*null_fd, STDOUT_FILENO);
}

static void silence_stdout_end(int saved_fd, int null_fd)
{
    fflush(stdout);
    if (saved_fd >= 0) {
        dup2(saved_fd, STDOUT_FILENO);
        close(saved_fd);
    }
    if (null_fd >= 0)
        close(null_fd);
}

START_TEST(test_print_hex_variants)
{
    uint8_t buf[37];
    for (size_t i = 0; i < sizeof(buf); i++) {
        buf[i] = (i % 3 == 0) ? (uint8_t)(0x01 + (i % 10)) : (uint8_t)('A' + (i % 26));
    }

    int saved = -1, null_fd = -1;
    silence_stdout_start(&saved, &null_fd);
    vmi_print_hex(buf, 0);
    vmi_print_hex(buf, 1);
    vmi_print_hex(buf, 16);
    vmi_print_hex(buf, 17);
    vmi_print_hex(buf, 32);
    vmi_print_hex(buf, sizeof(buf));
    vmi_print_hex(NULL, 0);
    silence_stdout_end(saved, null_fd);
}
END_TEST

START_TEST(test_print_hex_mem_wrappers)
{
    uint8_t *ram = g_malloc0(RAM_SIZE);
    map_ia32e_4kb(ram, PML4_PA, PDPT_PA, PD_PA, PT_PA, TEST_VA, DATA_PA);
    memcpy(ram + DATA_PA, "ABCDEFGHIJKLMNOPQRST\x01\x02\x03\x04", 24);

    vmi_instance_t vmi = make_mock_vmi(ram, RAM_SIZE, VMI_PM_IA32E, VMI_OS_LINUX);
    vmi->kpgd = PML4_PA;
    sym_cache_set(vmi, 0, 0, "print_sym", TEST_VA);

    int saved = -1, null_fd = -1;
    silence_stdout_start(&saved, &null_fd);
    vmi_print_hex_pa(vmi, DATA_PA, 24);
    vmi_print_hex_va(vmi, TEST_VA, 0, 24);
    vmi_print_hex_ksym(vmi, "print_sym", 24);
    vmi_print_hex_pa(vmi, RAM_SIZE + 0x100, 16);
    silence_stdout_end(saved, null_fd);

    free_mock_vmi(vmi);
    g_free(ram);
}
END_TEST

TCase *print_tcase(void)
{
    TCase *tc_print = tcase_create("LibVMI Print");
    tcase_add_test(tc_print, test_print_hex_variants);
    tcase_add_test(tc_print, test_print_hex_mem_wrappers);
    return tc_print;
}
