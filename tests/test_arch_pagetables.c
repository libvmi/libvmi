/* The LibVMI Library is an introspection library that simplifies access to
 * memory in a target virtual machine or in a file containing a dump of
 * a system's physical memory.  LibVMI is based on the XenAccess Library.
 *
 * Copyright 2026 VMITools Project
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
#include <libvmi/arch/amd64.h>
#include <libvmi/arch/intel.h>
#include <libvmi/arch/arm_aarch64.h>
#include <libvmi/arch/arch_interface.h>
#include "check_tests.h"
#include "test_helpers.h"

#define RAM_SIZE (256 * 1024)

START_TEST(test_ia32e_v2p_and_get_pages)
{
    uint8_t *ram = g_malloc0(RAM_SIZE);
    addr_t pml4 = 0x1000, pdpt = 0x2000, pd = 0x3000, pt = 0x4000, data_pa = 0x5000;
    addr_t va4k = 0x0000000000401020ULL;
    addr_t va2m = 0x0000000000802040ULL;
    addr_t va1g = 0x0000000080003080ULL;
    addr_t unmapped = 0x0000000100000000ULL;

    map_ia32e_4kb(ram, pml4, pdpt, pd, pt, va4k, data_pa);
    map_ia32e_2mb(ram, pml4, pdpt, pd, va2m, 0x200000);
    map_ia32e_1gb(ram, pml4, pdpt, va1g, 0x40000000);

    vmi_instance_t vmi = make_mock_vmi(ram, RAM_SIZE, VMI_PM_IA32E, VMI_OS_LINUX);
    page_info_t info;

    memset(&info, 0, sizeof(info));
    ck_assert_int_eq(v2p_ia32e(vmi, 0, VMI_PM_NONE, pml4, va4k, &info), VMI_SUCCESS);
    ck_assert_uint_eq(info.paddr, data_pa + 0x20);
    ck_assert_uint_eq(info.size, VMI_PS_4KB);

    memset(&info, 0, sizeof(info));
    ck_assert_int_eq(v2p_ia32e(vmi, 0, VMI_PM_NONE, pml4, va2m, &info), VMI_SUCCESS);
    ck_assert_uint_eq(info.size, VMI_PS_2MB);

    memset(&info, 0, sizeof(info));
    ck_assert_int_eq(v2p_ia32e(vmi, 0, VMI_PM_NONE, pml4, va1g, &info), VMI_SUCCESS);
    ck_assert_uint_eq(info.size, VMI_PS_1GB);

    /* Non-present lookup at PML4/PDPT/PD/PT */
    memset(&info, 0, sizeof(info));
    ck_assert_int_eq(v2p_ia32e(vmi, 0, VMI_PM_NONE, pml4, unmapped, &info), VMI_FAILURE);
    memset(&info, 0, sizeof(info));
    ck_assert_int_eq(v2p_ia32e(vmi, 0, VMI_PM_NONE, pml4, 0x402000ULL, &info), VMI_FAILURE);

    /* Non-present at PDPT, PD, PT levels */
    mock_write_u64(ram, pml4 + 1 * 8, ((RAM_SIZE + 0x2000) & ~0xfffULL) | 0x3ULL);
    memset(&info, 0, sizeof(info));
    ck_assert_int_eq(v2p_ia32e(vmi, 0, VMI_PM_NONE, pml4, (1ULL << 39), &info), VMI_FAILURE);
    memset(&info, 0, sizeof(info));
    ck_assert_int_eq(v2p_ia32e(vmi, 0, VMI_PM_NONE, pml4, 0x0000000040000000ULL, &info), VMI_FAILURE);
    memset(&info, 0, sizeof(info));
    ck_assert_int_eq(v2p_ia32e(vmi, 0, VMI_PM_NONE, pml4, 0x0000000000600000ULL, &info), VMI_FAILURE);
    mock_write_u64(ram, pml4 + 1 * 8, 0);
    /* Out-of-RAM DTB */
    memset(&info, 0, sizeof(info));
    ck_assert_int_eq(v2p_ia32e(vmi, 0, VMI_PM_NONE, RAM_SIZE + 0x2000, va4k, &info), VMI_FAILURE);

    /* get_pages_ia32e enumerates 4KB, 2MB, and 1GB entries */
    GSList *pages = get_pages_ia32e(vmi, 0, VMI_PM_NONE, pml4);
    ck_assert_ptr_nonnull(pages);
    ck_assert_uint_ge(g_slist_length(pages), 3);
    g_slist_free_full(pages, g_free);

    /* Duplicate entry inside PDPT/PD/PT exercises is_duplicate */
    mock_write_u64(ram, pt + 16 * 8, (data_pa & ~0xfffULL) | 0x3ULL);
    mock_write_u64(ram, pt + 17 * 8, (data_pa & ~0xfffULL) | 0x3ULL);
    pages = get_pages_ia32e(vmi, 0, VMI_PM_NONE, pml4);
    g_slist_free_full(pages, g_free);

    /* Out-of-range DTB */
    pages = get_pages_ia32e(vmi, 0, VMI_PM_NONE, RAM_SIZE + 0x1000);
    ck_assert_ptr_null(pages);

    free_mock_vmi(vmi);
    g_free(ram);
}
END_TEST

START_TEST(test_pae_and_nopae_v2p_and_get_pages)
{
    uint8_t *ram = g_malloc0(RAM_SIZE);
    addr_t pdpt = 0x1000, pd = 0x2000, pt = 0x3000, data_pa = 0x4000;
    addr_t va4k = 0x00401020ULL;
    addr_t va2m = 0x00802040ULL;

    map_pae_4kb(ram, pdpt, pd, pt, va4k, data_pa);
    map_pae_2mb(ram, pdpt, pd, va2m, 0x200000);

    vmi_instance_t vmi = make_mock_vmi(ram, RAM_SIZE, VMI_PM_PAE, VMI_OS_LINUX);
    page_info_t info;

    memset(&info, 0, sizeof(info));
    ck_assert_int_eq(v2p_pae(vmi, 0, VMI_PM_NONE, pdpt, va4k, &info), VMI_SUCCESS);
    ck_assert_uint_eq(info.paddr, data_pa + 0x20);
    ck_assert_uint_eq(info.size, VMI_PS_4KB);

    memset(&info, 0, sizeof(info));
    ck_assert_int_eq(v2p_pae(vmi, 0, VMI_PM_NONE, pdpt, va2m, &info), VMI_SUCCESS);
    ck_assert_uint_eq(info.size, VMI_PS_2MB);

    memset(&info, 0, sizeof(info));
    ck_assert_int_eq(v2p_pae(vmi, 0, VMI_PM_NONE, pdpt, 0x00402000ULL, &info), VMI_FAILURE);

    /* Non-present at PDPT, PD, PT + out-of-RAM */
    memset(&info, 0, sizeof(info));
    (void)v2p_pae(vmi, 0, VMI_PM_NONE, pdpt, 0x80000000ULL, &info);
    memset(&info, 0, sizeof(info));
    ck_assert_int_eq(v2p_pae(vmi, 0, VMI_PM_NONE, pdpt, 0x00600000ULL, &info), VMI_FAILURE);
    memset(&info, 0, sizeof(info));
    ck_assert_int_eq(v2p_pae(vmi, 0, VMI_PM_NONE, RAM_SIZE + 0x2000, va4k, &info), VMI_FAILURE);

    GSList *pages = get_pages_pae(vmi, 0, VMI_PM_NONE, pdpt);
    ck_assert_ptr_nonnull(pages);
    ck_assert_uint_ge(g_slist_length(pages), 2);
    g_slist_free_full(pages, g_free);

    /* Switch to LEGACY (no-PAE) with fresh mock_vmi so memory_cache is clean */
    free_mock_vmi(vmi);
    memset(ram, 0, RAM_SIZE);
    vmi = make_mock_vmi(ram, RAM_SIZE, VMI_PM_LEGACY, VMI_OS_LINUX);
    vmi->x86.pse = 1;
    addr_t npd = 0x5000, npt = 0x6000;
    addr_t va4m = 0x00800040ULL;
    map_nopae_4kb(ram, npd, npt, va4k, data_pa);
    map_nopae_4mb(ram, npd, va4m, 0x00400000);
    vmi->page_mode = VMI_PM_LEGACY;

    memset(&info, 0, sizeof(info));
    ck_assert_int_eq(v2p_nopae(vmi, 0, VMI_PM_NONE, npd, va4k, &info), VMI_SUCCESS);
    ck_assert_uint_eq(info.paddr, data_pa + 0x20);
    ck_assert_uint_eq(info.size, VMI_PS_4KB);

    memset(&info, 0, sizeof(info));
    ck_assert_int_eq(v2p_nopae(vmi, 0, VMI_PM_NONE, npd, va4m, &info), VMI_SUCCESS);
    ck_assert_uint_eq(info.size, VMI_PS_4MB);

    memset(&info, 0, sizeof(info));
    ck_assert_int_eq(v2p_nopae(vmi, 0, VMI_PM_NONE, npd, 0x20000000ULL, &info), VMI_FAILURE);

    /* Non-present at PT + out-of-RAM */
    memset(&info, 0, sizeof(info));
    ck_assert_int_eq(v2p_nopae(vmi, 0, VMI_PM_NONE, npd, 0x00402000ULL, &info), VMI_FAILURE);
    memset(&info, 0, sizeof(info));
    ck_assert_int_eq(v2p_nopae(vmi, 0, VMI_PM_NONE, RAM_SIZE + 0x2000, va4k, &info), VMI_FAILURE);

    pages = get_pages_nopae(vmi, 0, VMI_PM_NONE, npd);
    ck_assert_ptr_nonnull(pages);
    ck_assert_uint_ge(g_slist_length(pages), 2);
    g_slist_free_full(pages, g_free);

    free_mock_vmi(vmi);
    g_free(ram);
}
END_TEST

START_TEST(test_aarch64_v2p_and_page_mode)
{
    uint8_t *ram = g_malloc0(RAM_SIZE);
    addr_t l0 = 0x1000, l1 = 0x2000, l2 = 0x3000, l3 = 0x4000, data_pa = 0x5000;
    addr_t va4k = 0x0000000000401020ULL;
    addr_t va_l1 = 0x0000000080002000ULL;
    addr_t va_l2 = 0x0000000000803000ULL;

    map_aarch64_4kb_l3(ram, l0, l1, l2, l3, va4k, data_pa);
    map_aarch64_4kb_block_l1(ram, l0, l1, va_l1, 0x40000000ULL);
    map_aarch64_4kb_block_l2(ram, l0, l1, l2, va_l2, 0x200000ULL);

    vmi_instance_t vmi = make_mock_vmi(ram, RAM_SIZE, VMI_PM_AARCH64, VMI_OS_LINUX);
    vmi->arm64.tg0 = VMI_PS_4KB; /* 4KB granule */
    vmi->arm64.tg1 = VMI_PS_4KB; /* 4KB granule */
    vmi->arm64.t0sz = 16;
    vmi->kpgd = 0xdead000;
    vmi->arm64.t1sz = 16;

    page_info_t info;
    memset(&info, 0, sizeof(info));
    ck_assert_int_eq(v2p_aarch64(vmi, 0, VMI_PM_NONE, l0, va4k, &info), VMI_SUCCESS);
    ck_assert_uint_eq(info.paddr, data_pa + 0x20);

    memset(&info, 0, sizeof(info));
    ck_assert_int_eq(v2p_aarch64(vmi, 0, VMI_PM_NONE, l0, va_l1, &info), VMI_SUCCESS);

    memset(&info, 0, sizeof(info));
    ck_assert_int_eq(v2p_aarch64(vmi, 0, VMI_PM_NONE, l0, va_l2, &info), VMI_SUCCESS);

    /* Unmapped VA */
    memset(&info, 0, sizeof(info));
    ck_assert_int_eq(v2p_aarch64(vmi, 0, VMI_PM_NONE, l0, 0x0000000100000000ULL, &info), VMI_FAILURE);

    /* Kernel VA (TTBR1 path: pt == vmi->kpgd) */
    vmi->kpgd = l0;
    vmi->arm64.tg1 = VMI_PS_4KB;
    vmi->arm64.t1sz = 16;
    memset(&info, 0, sizeof(info));
    (void)v2p_aarch64(vmi, 0, VMI_PM_NONE, l0, 0xffff000000401020ULL, &info);
    vmi->kpgd = 0xdead000;
    /* 64KB 3-level walk */
    vmi->arm64.tg0 = VMI_PS_64KB;
    vmi->arm64.t0sz = 16;
    memset(&info, 0, sizeof(info));
    (void)v2p_aarch64(vmi, 0, VMI_PM_NONE, l0, va4k, &info);

    /* Invalid granule fallback */
    vmi->arm64.tg0 = 0;
    memset(&info, 0, sizeof(info));
    ck_assert_int_eq(v2p_aarch64(vmi, 0, VMI_PM_NONE, l0, va4k, &info), VMI_FAILURE);
    /* 39-bit 3-level 4KB walk (t0sz = 25) */
    vmi->arm64.tg0 = VMI_PS_4KB;
    vmi->arm64.t0sz = 25;
    memset(&info, 0, sizeof(info));
    (void)v2p_aarch64(vmi, 0, VMI_PM_NONE, l1, va4k, &info);
    /* 64KB granule config (tg0 = VMI_PS_64KB) */
    vmi->arm64.tg0 = VMI_PS_64KB;
    vmi->arm64.t0sz = 22;
    memset(&info, 0, sizeof(info));
    (void)v2p_aarch64(vmi, 0, VMI_PM_NONE, l0, va4k, &info);

    free_mock_vmi(vmi);
    g_free(ram);
}
END_TEST

TCase *arch_pagetables_tcase(void)
{
    TCase *tc = tcase_create("LibVMI Arch Pagetables");
    tcase_add_test(tc, test_ia32e_v2p_and_get_pages);
    tcase_add_test(tc, test_pae_and_nopae_v2p_and_get_pages);
    tcase_add_test(tc, test_aarch64_v2p_and_page_mode);
    return tc;
}
