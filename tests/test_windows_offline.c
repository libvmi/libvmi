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
#include <stdio.h>
#include <fcntl.h>
#include <unistd.h>
#include <libvmi/libvmi.h>
#include <libvmi/os/windows/windows.h>
#include <libvmi/peparse.h>
#include "check_tests.h"
#include "test_helpers.h"

extern void dump_exports(vmi_instance_t vmi, struct export_table *et, const access_context_t *ctx);
static status_t mock_win_get_offset(vmi_instance_t v, const char *name, addr_t *off)
{
    (void)v;
    if (name && strcmp(name, "win_tasks") == 0) {
        *off = 0x10;
        return VMI_SUCCESS;
    }
    return VMI_FAILURE;
}

extern status_t windows_kdbg_lookup(vmi_instance_t vmi, const char *symbol, addr_t *address);
extern addr_t eprocess_list_search(vmi_instance_t vmi, addr_t list_head, int offset, size_t len, void *value);

static const char *KDBG_SYMS[] = {
    "KernBase",
    "BreakpointWithStatus",
    "SavedContext",
    "KiCallUserMode",
    "KeUserCallbackDispatcher",
    "PsLoadedModuleList",
    "PsActiveProcessHead",
    "PspCidTable",
    "ExpSystemResourcesList",
    "ExpPagedPoolDescriptor",
    "ExpNumberOfPagedPools",
    "KeTimeIncrement",
    "KeBugCheckCallbackListHead",
    "KiBugcheckData",
    "IopErrorLogListHead",
    "ObpRootDirectoryObject",
    "ObpTypeObjectType",
    "MmSystemCacheStart",
    "MmSystemCacheEnd",
    "MmSystemCacheWs",
    "MmPfnDatabase",
    "MmSystemPtesStart",
    "MmSystemPtesEnd",
    "MmSubsectionBase",
    "MmNumberOfPagingFiles",
    "MmLowestPhysicalPage",
    "MmHighestPhysicalPage",
    "MmNumberOfPhysicalPages",
    "MmMaximumNonPagedPoolInBytes",
    "MmNonPagedSystemStart",
    "MmNonPagedPoolStart",
    "MmNonPagedPoolEnd",
    "MmPagedPoolStart",
    "MmPagedPoolEnd",
    "MmPagedPoolInformation",
    "MmPageSize",
    "MmSizeOfPagedPoolInBytes",
    "MmTotalCommitLimit",
    "MmTotalCommittedPages",
    "MmSharedCommit",
    "MmDriverCommit",
    "MmProcessCommit",
    "MmPagedPoolCommit",
    "MmExtendedCommit",
    "MmZeroedPageListHead",
    "MmFreePageListHead",
    "MmStandbyPageListHead",
    "MmModifiedPageListHead",
    "MmModifiedNoWritePageListHead",
    "MmAvailablePages",
    "MmResidentAvailablePages",
    "PoolTrackTable",
    "NonPagedPoolDescriptor",
    "MmHighestUserAddress",
    "MmSystemRangeStart",
    "MmUserProbeAddress",
    "KdPrintCircularBuffer",
    "KdPrintCircularBufferEnd",
    "KdPrintWritePointer",
    "KdPrintRolloverCount",
    "MmLoadedUserImageList",
    "NtBuildLab",
    "KiNormalSystemCall",
    "KiProcessorBlock",
    "MmUnloadedDrivers",
    "MmLastUnloadedDriver",
    "MmTriageActionTaken",
    "MmSpecialPoolTag",
    "KernelVerifier",
    "MmVerifierData",
    "MmAllocatedNonPagedPool",
    "MmPeakCommitment",
    "MmTotalCommitLimitMaximum",
    "CmNtCSDVersion",
    "MmPhysicalMemoryBlock",
    "MmSessionBase",
    "MmSessionSize",
    "MmSystemParentTablePage",
    "MmVirtualTranslationBase",
    "KdPrintCircularBufferPtr",
    "KdPrintBufferSize",
    "KeLoaderBlock",
    "IopNumTriageDumpDataBlocks",
    "IopTriageDumpDataBlocks",
    "VfCrashDataBlock",
};

#define RAM_SIZE (64 * 1024)
#define PE_BASE  0x1000

START_TEST(test_kdbg_symbol_offset_all)
{
    uint8_t *ram = g_malloc0(RAM_SIZE);
    vmi_instance_t vmi = make_mock_vmi(ram, RAM_SIZE, VMI_PM_IA32E, VMI_OS_WINDOWS);
    windows_instance_t wi = g_malloc0(sizeof(struct windows_instance));
    wi->kdbg_va = 0x2000;
    wi->ntoskrnl = 0x2000;
    wi->kdbg_offset = 0;
    vmi->os_data = wi;
    vmi->os_interface->os_get_offset = mock_win_get_offset;
    vmi->kpgd = 0x1000;
    map_ia32e_4kb(ram, 0x1000, 0x5000, 0x6000, 0x7000, 0x2000, 0x2000);
    map_ia32e_4kb(ram, 0x1000, 0x5000, 0x6000, 0x7000, 0x3000, 0x3000);

    addr_t addr = 0;
    size_t n = sizeof(KDBG_SYMS) / sizeof(KDBG_SYMS[0]);
    for (size_t i = 0; i < n; i++) {
        (void)windows_kdbg_lookup(vmi, KDBG_SYMS[i], &addr);
    }
    ck_assert_int_eq(windows_kdbg_lookup(vmi, "NoSuchKdbgSymbol", &addr), VMI_FAILURE);

    free_mock_vmi(vmi);
    g_free(ram);
}
END_TEST

START_TEST(test_peparse_idd_and_exports)
{
    struct optional_header_pe32 oh32;
    struct optional_header_pe32plus oh64;
    memset(&oh32, 0, sizeof(oh32));
    memset(&oh64, 0, sizeof(oh64));
    oh32.number_of_rva_and_sizes = 16;
    oh64.number_of_rva_and_sizes = 16;

    for (uint32_t id = 0; id < 16; id++) {
        oh32.idd[id].virtual_address = 0x1000 + id * 0x100;
        oh64.idd[id].virtual_address = 0x2000 + id * 0x100;
    }

    uint16_t magic = IMAGE_PE32_MAGIC;
    for (uint32_t id = 0; id < 16; id++) {
        addr_t r = peparse_get_idd_rva(id, &magic, (magic == IMAGE_PE32_MAGIC ? (void *)&oh32 : (void *)&oh64), &oh32, &oh64);
        if (id == 0) ck_assert_uint_eq(r, 0x1000);
    }
    ck_assert_uint_eq(peparse_get_idd_rva(99, &magic, (magic == IMAGE_PE32_MAGIC ? (void *)&oh32 : (void *)&oh64), &oh32, &oh64), 0);

    magic = IMAGE_PE32_PLUS_MAGIC;
    for (uint32_t id = 0; id < 16; id++) {
        addr_t r = peparse_get_idd_rva(id, &magic, (magic == IMAGE_PE32_MAGIC ? (void *)&oh32 : (void *)&oh64), &oh32, &oh64);
        if (id == 0) ck_assert_uint_eq(r, 0x2000);
    }
    ck_assert_uint_eq(peparse_get_idd_rva(99, &magic, (magic == IMAGE_PE32_MAGIC ? (void *)&oh32 : (void *)&oh64), &oh32, &oh64), 0);

    magic = 0x1234;
    ck_assert_uint_eq(peparse_get_idd_rva(0, &magic, &oh32, &oh32, &oh64), 0);
    magic = IMAGE_PE32_MAGIC;
    ck_assert_uint_eq(peparse_get_idd_rva(0, &magic, &oh32, NULL, NULL), 0x1000);
    magic = IMAGE_PE32_PLUS_MAGIC;
    ck_assert_uint_eq(peparse_get_idd_rva(0, &magic, &oh64, NULL, NULL), 0x2000);
    ck_assert_uint_eq(peparse_get_idd_rva(0, &magic, NULL, NULL, NULL), 0);
    ck_assert_uint_eq(peparse_get_idd_rva(0, NULL, NULL, &oh32, &oh64), 0x1000);
    ck_assert_uint_eq(peparse_get_idd_rva(0, NULL, NULL, NULL, &oh64), 0x2000);
    ck_assert_uint_eq(peparse_get_idd_rva(99, NULL, NULL, &oh32, &oh64), 0);

    /* Synthetic PE32+ image with export directory in mock RAM */
    uint8_t *ram = g_malloc0(RAM_SIZE);
    struct dos_header dh;
    memset(&dh, 0, sizeof(dh));
    dh.signature = 0x5A4D; /* MZ */
    dh.offset_to_pe = 0x80;
    memcpy(ram + PE_BASE, &dh, sizeof(dh));

    struct pe_header pe;
    memset(&pe, 0, sizeof(pe));
    pe.signature = 0x00004550; /* PE\0\0 */
    pe.machine = 0x8664;
    pe.number_of_sections = 1;
    pe.size_of_optional_header = sizeof(oh64);
    memcpy(ram + PE_BASE + 0x80, &pe, sizeof(pe));

    struct optional_header_pe32plus img_oh64;
    memset(&img_oh64, 0, sizeof(img_oh64));
    img_oh64.magic = IMAGE_PE32_PLUS_MAGIC;
    img_oh64.idd[IMAGE_DIRECTORY_ENTRY_EXPORT].virtual_address = 0x400;
    img_oh64.idd[IMAGE_DIRECTORY_ENTRY_EXPORT].size = 0x200;
    memcpy(ram + PE_BASE + 0x80 + sizeof(pe), &img_oh64, sizeof(img_oh64));

    /* Export table at RVA 0x400 */
    struct export_table et;
    memset(&et, 0, sizeof(et));
    et.name = 0x500;
    et.base = 1;
    et.number_of_functions = 2;
    et.number_of_names = 2;
    et.address_of_functions = 0x440;
    et.address_of_names = 0x450;
    et.address_of_name_ordinals = 0x460;
    memcpy(ram + PE_BASE + 0x400, &et, sizeof(et));

    uint32_t funcs[2] = { 0x1111, 0x2222 };
    uint32_t names[2] = { 0x520, 0x530 };
    uint16_t ords[2]  = { 0, 1 };
    memcpy(ram + PE_BASE + 0x440, funcs, sizeof(funcs));
    memcpy(ram + PE_BASE + 0x450, names, sizeof(names));
    memcpy(ram + PE_BASE + 0x460, ords, sizeof(ords));
    strcpy((char *)(ram + PE_BASE + 0x500), "ntoskrnl.exe");
    strcpy((char *)(ram + PE_BASE + 0x520), "ExportOne");
    strcpy((char *)(ram + PE_BASE + 0x530), "ExportTwo");

    vmi_instance_t vmi = make_mock_vmi(ram, RAM_SIZE, VMI_PM_IA32E, VMI_OS_WINDOWS);
    ACCESS_CONTEXT(ctx, .translate_mechanism = VMI_TM_NONE, .addr = PE_BASE);

    char *name = windows_rva_to_export(vmi, 0x1111, &ctx);
    ck_assert_ptr_nonnull(name);
    ck_assert_str_eq(name, "ExportOne");
    free(name);

    ck_assert_ptr_null(windows_rva_to_export(vmi, 0x9999, &ctx));
    /* Invalid PE header */
    ACCESS_CONTEXT(bad_ctx, .translate_mechanism = VMI_TM_NONE, .addr = 0x7000);
    ck_assert_ptr_null(windows_rva_to_export(vmi, 0x1111, &bad_ctx));

    /* dump_exports with stdout silenced */
    fflush(stdout);
    int saved = dup(STDOUT_FILENO);
    int null_fd = open("/dev/null", O_WRONLY);
    if (null_fd >= 0) dup2(null_fd, STDOUT_FILENO);
    dump_exports(vmi, &et, &ctx);
    fflush(stdout);
    if (saved >= 0) {
        dup2(saved, STDOUT_FILENO);
        close(saved);
    }
    if (null_fd >= 0) close(null_fd);

    free_mock_vmi(vmi);
    g_free(ram);
}
END_TEST

START_TEST(test_eprocess_list_search_synthetic)
{
    uint8_t *ram = g_malloc0(RAM_SIZE);
    /* Build 3-node circular doubly-linked list via ActiveProcessLinks at offset 0x10 */
    const addr_t p1 = 0x2000, p2 = 0x3000, p3 = 0x4000;
    const int links_off = 0x10;
    const int pid_off = 0x20;
    const int name_off = 0x30;

    /* Flink chain: p1 -> p2 -> p3 -> p1 */
    mock_write_u64(ram, p1 + links_off, p2 + links_off);
    mock_write_u64(ram, p2 + links_off, p3 + links_off);
    mock_write_u64(ram, p3 + links_off, p1 + links_off);
    /* Blink chain */
    mock_write_u64(ram, p1 + links_off + 8, p3 + links_off);
    mock_write_u64(ram, p2 + links_off + 8, p1 + links_off);
    mock_write_u64(ram, p3 + links_off + 8, p2 + links_off);

    uint32_t pid1 = 4, pid2 = 100, pid3 = 200;
    mock_write_u32(ram, p1 + pid_off, pid1);
    mock_write_u32(ram, p2 + pid_off, pid2);
    mock_write_u32(ram, p3 + pid_off, pid3);
    strcpy((char *)(ram + p1 + name_off), "System");
    strcpy((char *)(ram + p2 + name_off), "lsass.exe");
    strcpy((char *)(ram + p3 + name_off), "explorer.exe");

    vmi_instance_t vmi = make_mock_vmi(ram, RAM_SIZE, VMI_PM_IA32E, VMI_OS_WINDOWS);
    vmi->kpgd = 0x1000;
    windows_instance_t wi = g_malloc0(sizeof(struct windows_instance));
    wi->tasks_offset = links_off;
    wi->pid_offset = pid_off;
    wi->pname_offset = name_off;
    vmi->os_data = wi;
    vmi->os_interface->os_get_offset = mock_win_get_offset;

    /* Map PA==VA identities for p1/p2/p3 using 4KB ia32e entries */
    addr_t pml4 = 0x1000, pdpt = 0x5000, pd = 0x6000, pt = 0x7000;
    map_ia32e_4kb(ram, pml4, pdpt, pd, pt, p1, p1);
    map_ia32e_4kb(ram, pml4, pdpt, pd, pt, p2, p2);
    map_ia32e_4kb(ram, pml4, pdpt, pd, pt, p3, p3);

    uint32_t first_pid = 4;
    addr_t found = eprocess_list_search(vmi, p1, pid_off, sizeof(first_pid), &first_pid);
    ck_assert_uint_eq(found, p1 + links_off);

    uint32_t target_pid = 200;
    found = eprocess_list_search(vmi, p1, pid_off, sizeof(target_pid), &target_pid);
    ck_assert_uint_eq(found, p3 + links_off);

    uint32_t missing_pid = 9999;
    found = eprocess_list_search(vmi, p1, pid_off, sizeof(missing_pid), &missing_pid);
    ck_assert_uint_eq(found, 0);

    /* Unmapped head */
    found = eprocess_list_search(vmi, 0x9000, pid_off, sizeof(missing_pid), &missing_pid);
    ck_assert_uint_eq(found, 0);

    free_mock_vmi(vmi);
    g_free(ram);
}
END_TEST

static const char *WIN_CFG_KEYS[] = {
    "win_ntoskrnl",
    "win_ntoskrnl_va",
    "win_tasks",
    "win_pdbase",
    "win_pid",
    "win_pname",
    "win_kdvb",
    "win_sysproc",
    "win_kpcr",
    "win_kdbg",
    "kpgd",
};

extern void windows_read_config_ghashtable_entries(char *key, gpointer value, vmi_instance_t vmi);

START_TEST(test_windows_config_ghashtable_all)
{
    uint8_t *ram = g_malloc0(16 * 1024);
    vmi_instance_t vmi = make_mock_vmi(ram, 16 * 1024, VMI_PM_IA32E, VMI_OS_WINDOWS);
    windows_instance_t wi = g_malloc0(sizeof(struct windows_instance));
    vmi->os_data = wi;

    addr_t dummy_val = 0x456;
    char *str_val = "/tmp/dummy.json";
    size_t n = sizeof(WIN_CFG_KEYS) / sizeof(WIN_CFG_KEYS[0]);
    for (size_t i = 0; i < n; i++) {
        gpointer v = (strcmp(WIN_CFG_KEYS[i], "sysmap") == 0) ? (gpointer)str_val : (gpointer)&dummy_val;
        windows_read_config_ghashtable_entries((char *)WIN_CFG_KEYS[i], v, vmi);
    }
    windows_read_config_ghashtable_entries("unknown_key", &dummy_val, vmi);

    free_mock_vmi(vmi);
    g_free(ram);
}
END_TEST

static const char *WIN_OFFSET_KEYS[] = {
    "win_ntoskrnl",
    "win_ntoskrnl_va",
    "win_tasks",
    "win_pdbase",
    "win_pid",
    "win_pname",
    "win_kdvb",
    "win_sysproc",
    "win_kpcr",
    "win_kdbg",
    "kpgd",
};

extern status_t windows_get_offset(vmi_instance_t vmi, const char *offset_name, addr_t *offset);
extern addr_t get_ntoskrnl_base(vmi_instance_t vmi, addr_t page_paddr);

START_TEST(test_windows_get_offset_all)
{
    uint8_t *ram = g_malloc0(16 * 1024);
    vmi_instance_t vmi = make_mock_vmi(ram, 16 * 1024, VMI_PM_IA32E, VMI_OS_WINDOWS);
    addr_t off = 0;

    /* NULL os_data */
    ck_assert_int_eq(windows_get_offset(vmi, "win_tasks", &off), VMI_FAILURE);

    windows_instance_t wi = g_malloc0(sizeof(struct windows_instance));
    wi->ntoskrnl = 0x1000;
    wi->ntoskrnl_va = 0xfffff80000001000ULL;
    wi->tasks_offset = 0x188;
    wi->pdbase_offset = 0x28;
    wi->pid_offset = 0x180;
    wi->pname_offset = 0x2e0;
    wi->kdbg_va = 0x3000;
    wi->kdbg_offset = 0x400;
    wi->kpcr_offset = 0x500;
    wi->sysproc = 0x700;
    vmi->os_data = wi;

    size_t n = sizeof(WIN_OFFSET_KEYS) / sizeof(WIN_OFFSET_KEYS[0]);
    for (size_t i = 0; i < n; i++) {
        (void)windows_get_offset(vmi, WIN_OFFSET_KEYS[i], &off);
    }
    ck_assert_int_eq(windows_get_offset(vmi, "win_unknown", &off), VMI_FAILURE);

    free_mock_vmi(vmi);
    g_free(ram);
}
END_TEST


START_TEST(test_windows_get_ntoskrnl_base_scan)
{
    uint8_t *ram = g_malloc0(RAM_SIZE);
    const addr_t base = 0x2000;
    struct dos_header dh = { .signature = 0x5A4D, .offset_to_pe = 0x80 };
    struct pe_header pe = { .signature = 0x4550, .machine = 0x8664, .number_of_sections = 1, .size_of_optional_header = sizeof(struct optional_header_pe32plus) };
    struct optional_header_pe32plus oh;
    memset(&oh, 0, sizeof(oh));
    oh.magic = IMAGE_PE32_PLUS_MAGIC;
    oh.number_of_rva_and_sizes = 16;
    oh.idd[IMAGE_DIRECTORY_ENTRY_EXPORT].virtual_address = 0x400;
    oh.idd[IMAGE_DIRECTORY_ENTRY_EXPORT].size = 0x100;
    struct export_table et;
    memset(&et, 0, sizeof(et));
    et.name = 0x480;

    memcpy(ram + base, &dh, sizeof(dh));
    memcpy(ram + base + 0x80, &pe, sizeof(pe));
    memcpy(ram + base + 0x80 + sizeof(pe), &oh, sizeof(oh));
    memcpy(ram + base + 0x400, &et, sizeof(et));
    strcpy((char *)(ram + base + 0x480), "ntoskrnl.exe");

    vmi_instance_t vmi = make_mock_vmi(ram, RAM_SIZE, VMI_PM_IA32E, VMI_OS_WINDOWS);
    ck_assert_uint_eq(get_ntoskrnl_base(vmi, 0), base);

    /* Non-matching name returns 0 */
    strcpy((char *)(ram + base + 0x480), "other.dll");
    ck_assert_uint_eq(get_ntoskrnl_base(vmi, 0), 0);

    free_mock_vmi(vmi);
    g_free(ram);
}
END_TEST


extern addr_t windows_find_eprocess(vmi_instance_t vmi, const char *name);

START_TEST(test_windows_find_eprocess_scan)
{
    /* Need > 1MB + 4096 bytes for find_pname_offset BLOCK_SIZE scan */
    size_t ram_sz = 2 * 1024 * 1024;
    uint8_t *ram = g_malloc0(ram_sz);
    vmi_instance_t vmi = make_mock_vmi(ram, ram_sz, VMI_PM_IA32E, VMI_OS_WINDOWS);

    windows_instance_t win = g_malloc0(sizeof(*win));
    win->version = VMI_OS_WINDOWS_7;
    win->pname_offset = 0;
    vmi->os_data = win;

    /* Place a Windows 7 EPROCESS magic (0x580003) at 0x2000 with "Idle" at +0x168 */
    mock_write_u32(ram, 0x2000, 0x580003);
    memcpy(ram + 0x2000 + 0x168, "Idle", 5);

    /* Place a second EPROCESS at 0x4000 named "System" */
    mock_write_u32(ram, 0x4000, 0x580003);
    memcpy(ram + 0x4000 + 0x168, "System", 7);

    /* First call discovers pname_offset via find_pname_offset, then finds System */
    addr_t found = windows_find_eprocess(vmi, "System");
    ck_assert_uint_eq(win->pname_offset, 0x168);
    ck_assert_uint_eq(found, 0x4000);

    /* Non-existent process returns 0 */
    ck_assert_uint_eq(windows_find_eprocess(vmi, "DoesNotExist"), 0);

    /* Not-found pname_offset path */
    win->pname_offset = 0;
    memset(ram + 0x2000 + 0x168, 0, 5);
    ck_assert_uint_eq(windows_find_eprocess(vmi, "System"), 0);

    g_free(win);
    vmi->os_data = NULL;
    free_mock_vmi(vmi);
    g_free(ram);
}
END_TEST


extern status_t windows_init(vmi_instance_t vmi, GHashTable *config);
extern bool json_profile_init(vmi_instance_t vmi, const char *path);
extern void json_profile_destroy(vmi_instance_t vmi);

static uint64_t g_win_cr3 = 0;
static uint64_t g_win_idtr = 0;
static uint64_t g_win_gs = 0;
static int g_win_fail_cr3 = 0;

static status_t mock_win_get_vcpureg(vmi_instance_t vmi, uint64_t *val, reg_t reg, unsigned long vcpu)
{
    (void)vmi;
    (void)vcpu;
    if (reg == CR3) {
        if (g_win_fail_cr3) return VMI_FAILURE;
        *val = g_win_cr3;
        return VMI_SUCCESS;
    }
    if (reg == IDTR_BASE) {
        *val = g_win_idtr;
        return VMI_SUCCESS;
    }
    if (reg == GS_BASE || reg == FS_BASE) {
        *val = g_win_gs;
        return VMI_SUCCESS;
    }
    *val = 0;
    return VMI_FAILURE;
}

START_TEST(test_windows_init_full_json)
{
    size_t ram_sz = 256 * 1024;
    uint8_t *ram = g_malloc0(ram_sz);
    vmi_instance_t vmi = make_mock_vmi(ram, ram_sz, VMI_PM_IA32E, VMI_OS_UNKNOWN);
    g_free(vmi->os_interface);
    vmi->os_interface = NULL;
    vmi->max_physical_address = ram_sz;

    /* Layout in IA32E page tables (PML4=0x2000, PDPT=0x3000, PD=0x4000, PT=0x5000):
     *   ntoskrnl_va = 0xfffff80001000000 -> PA 0x10000 ("MZ" header)
     *   IDT VA      = 0xfffff80001001000 -> PA 0x11000
     *   SysProc VA  = 0xfffff80001002000 -> PA 0x12000
     *   MiState VA  = 0xfffff80001003000 -> PA 0x13000
     */
    const addr_t kbase_va = 0xfffff80001000000ULL;
    const addr_t idt_va   = 0xfffff80001001000ULL;
    const addr_t eproc_va = 0xfffff80001002000ULL;
    const addr_t mist_va  = 0xfffff80001003000ULL;
    const addr_t kbase_pa = 0x10000;
    const addr_t idt_pa   = 0x11000;
    const addr_t eproc_pa = 0x12000;
    const addr_t mist_pa  = 0x13000;

    map_ia32e_4kb(ram, 0x2000, 0x3000, 0x4000, 0x5000, kbase_va, kbase_pa);
    map_ia32e_4kb(ram, 0x2000, 0x3000, 0x4000, 0x5000, idt_va,   idt_pa);
    map_ia32e_4kb(ram, 0x2000, 0x3000, 0x4000, 0x5000, eproc_va, eproc_pa);
    map_ia32e_4kb(ram, 0x2000, 0x3000, 0x4000, 0x5000, mist_va,  mist_pa);

    /* "MZ" at ntoskrnl base */
    ram[kbase_pa] = 'M';
    ram[kbase_pa + 1] = 'Z';
    /* NtBuildNumber at kbase_pa + 0x200 = 19041 (Win10) */
    uint16_t build = 19041;
    memcpy(ram + kbase_pa + 0x200, &build, sizeof(build));
    /* PsInitialSystemProcess pointer at kbase_pa + 0x300 -> eproc_va */
    mock_write_u64(ram, kbase_pa + 0x300, eproc_va);
    /* _EPROCESS.DirectoryTableBase at +0x28 = 0x2000 */
    mock_write_u64(ram, eproc_pa + 0x28, 0x2000);
    /* KdVersionBlock->KernBase at kbase_pa + 1024 + 16 */
    mock_write_u64(ram, kbase_pa + 1024 + 16, kbase_va);
    /* MiState.Hardware.InvalidPteMask at +0x10 + 0x08 */
    mock_write_u64(ram, mist_pa + 0x18, 0x0000000000000000ULL);
    /* IDT[0] pointing to kbase_va + 0x400 (KiDivideErrorFault) */
    addr_t int0 = kbase_va + 0x400;
    uint16_t lo = (uint16_t)(int0 & 0xffff);
    uint16_t mid = (uint16_t)((int0 >> 16) & 0xffff);
    uint32_t hi = (uint32_t)(int0 >> 32);
    memcpy(ram + idt_pa + 0, &lo, 2);
    memcpy(ram + idt_pa + 6, &mid, 2);
    memcpy(ram + idt_pa + 8, &hi, 4);

    /* Rekall profile with all fields needed by init_from_json_profile_real, kpcr_find3, windows_init_pte, get_kpgd_from_json_profile */
    const char *rekall =
        "{\"$METADATA\": {\"ProfileClass\": \"Windows\", \"Type\": \"Profile\"},"
        " \"$STRUCTS\": {"
        "  \"_KPROCESS\": [512, {\"DirectoryTableBase\": [40, [\"unsigned long long\"]]}],"
        "  \"_EPROCESS\": [1024, {"
        "   \"ActiveProcessLinks\": [1096, [\"_LIST_ENTRY\"]],"
        "   \"UniqueProcessId\": [1088, [\"pointer\", [\"void\"]]],"
        "   \"ImageFileName\": [1448, [\"array\", 15, [\"unsigned char\"]]]"
        "  }],"
        "  \"_MMPTE_SOFTWARE\": [8, {"
        "   \"Protection\": [0, [\"BitField\", {\"start_bit\": 5, \"end_bit\": 10}]],"
        "   \"PageFileHigh\": [0, [\"BitField\", {\"start_bit\": 32, \"end_bit\": 64}]]"
        "  }],"
        "  \"_MMPTE_PROTOTYPE\": [8, {"
        "   \"ProtoAddress\": [0, [\"BitField\", {\"start_bit\": 16, \"end_bit\": 64}]],"
        "   \"SwizzleBit\": [0, [\"BitField\", {\"start_bit\": 4, \"end_bit\": 5}]]"
        "  }],"
        "  \"_MMPTE_HARDWARE\": [8, {"
        "   \"PageFrameNumber\": [0, [\"BitField\", {\"start_bit\": 12, \"end_bit\": 48}]]"
        "  }],"
        "  \"_MMPTE_TRANSITION\": [8, {"
        "   \"PageFrameNumber\": [0, [\"BitField\", {\"start_bit\": 12, \"end_bit\": 48}]]"
        "  }],"
        "  \"_MI_SYSTEM_INFORMATION\": [64, {\"Hardware\": [16, [\"_MI_HARDWARE_STATE\"]]}],"
        "  \"_MI_HARDWARE_STATE\": [32, {\"InvalidPteMask\": [8, [\"unsigned long long\"]]}],"
        "  \"_DBGKD_GET_VERSION64\": [40, {\"KernBase\": [16, [\"unsigned long long\"]]}]"
        " },"
        " \"$CONSTANTS\": {"
        "  \"KiDivideErrorFault\": 1024,"
        "  \"PsInitialSystemProcess\": 768,"
        "  \"NtBuildNumber\": 512,"
        "  \"MiState\": 12288, \"KdVersionBlock\": 1024"
        " }}";
    char *json_path = write_temp_fixture(".json", rekall, strlen(rekall));

    g_win_cr3 = 0x2000;
    g_win_idtr = idt_va;
    g_win_gs = 0;
    vmi->driver.get_vcpureg_ptr = mock_win_get_vcpureg;

    GHashTable *cfg = g_hash_table_new(g_str_hash, g_str_equal);
    g_hash_table_insert(cfg, "rekall_profile", json_path);

    /* NULL config check */
    ck_assert_int_eq(windows_init(vmi, NULL), VMI_FAILURE);

    ck_assert(json_profile_init(vmi, json_path));

    /* 1. Full windows_init with IA32E + kpcr_find3 + windows_init_pte + get_kpgd_from_json_profile */
    vmi->kpgd = 0;
    vmi->page_mode = VMI_PM_IA32E;
    ck_assert_int_eq(windows_init(vmi, cfg), VMI_SUCCESS);
    ck_assert_uint_eq(vmi->kpgd, 0x2000);
    ck_assert_uint_eq(((windows_instance_t)vmi->os_data)->ntoskrnl_va, kbase_va);

    /* 2. Re-run with VMI_PM_UNKNOWN to exercise find_page_mode (LEGACY -> PAE -> IA32E) */
    if (vmi->os_interface && vmi->os_interface->os_teardown)
        vmi->os_interface->os_teardown(vmi);
    g_free(vmi->os_interface);
    vmi->os_interface = NULL;
    /* 2. Pass win_ntoskrnl/va/pdbase + VMI_PM_UNKNOWN to trigger find_page_mode (LEGACY -> PAE -> IA32E) */
    uint64_t o_nk = kbase_pa, o_nk_va = kbase_va, o_pdb = 0x28;
    g_hash_table_insert(cfg, "win_ntoskrnl", &o_nk);
    g_hash_table_insert(cfg, "win_ntoskrnl_va", &o_nk_va);
    g_hash_table_insert(cfg, "win_pdbase", &o_pdb);
    vmi->mode = VMI_FILE;
    vmi->kpgd = 0x2000;
    vmi->page_mode = VMI_PM_UNKNOWN;
    (void)windows_init(vmi, cfg);
    vmi->mode = VMI_XEN;

    /* 3. Exercise find_page_mode directly on failure (empty RAM) + bad win_ntoskrnl */
    if (vmi->os_interface && vmi->os_interface->os_teardown)
        vmi->os_interface->os_teardown(vmi);
    g_free(vmi->os_interface);
    vmi->os_interface = NULL;
    g_hash_table_remove(cfg, "win_ntoskrnl");
    g_hash_table_remove(cfg, "win_ntoskrnl_va");
    vmi->mode = VMI_FILE;
    vmi->kpgd = 0x2000;
    vmi->page_mode = VMI_PM_IA32E;
    (void)windows_init(vmi, cfg);
    vmi->mode = VMI_XEN;

    /* 4. Unreadable MiState triggers windows_init_pte error branch */
    if (vmi->os_interface && vmi->os_interface->os_teardown)
        vmi->os_interface->os_teardown(vmi);
    g_free(vmi->os_interface);
    vmi->os_interface = NULL;
    /* Clear MiState page table entry */
    memset(ram + 0x5000 + (3 * 8), 0, 8);
    g_hash_table_insert(cfg, "win_ntoskrnl", &o_nk);
    g_hash_table_insert(cfg, "win_ntoskrnl_va", &o_nk_va);
    vmi->kpgd = 0x2000;
    vmi->page_mode = VMI_PM_IA32E;
    (void)windows_init(vmi, cfg);

    if (vmi->os_interface && vmi->os_interface->os_teardown)
        vmi->os_interface->os_teardown(vmi);
    g_free(vmi->os_interface);
    vmi->os_interface = NULL;
    json_profile_destroy(vmi);
    g_hash_table_destroy(cfg);
    free_mock_vmi(vmi);
    g_free(ram);
    unlink(json_path);
    g_free(json_path);
}
END_TEST


extern status_t init_from_kdbg(vmi_instance_t vmi);

static uint64_t g_kdbg_cr3 = 0;
static uint64_t g_kdbg_gs = 0;
static uint64_t g_kdbg_rip = 0;

static status_t mock_kdbg_get_vcpureg(vmi_instance_t vmi, uint64_t *val, reg_t reg, unsigned long vcpu)
{
    (void)vmi;
    (void)vcpu;
    if (reg == CR3) {
        *val = g_kdbg_cr3;
        return VMI_SUCCESS;
    }
    if (reg == GS_BASE || reg == FS_BASE) {
        *val = g_kdbg_gs;
        return VMI_SUCCESS;
    }
    if (reg == RIP) {
        *val = g_kdbg_rip;
        return VMI_SUCCESS;
    }
    *val = 0;
    return VMI_FAILURE;
}

static void build_minimal_pe64_with_kdbg(uint8_t *ram, addr_t pe_pa, addr_t kdbg_rva, addr_t kernbase_va)
{
    /* DOS header: "MZ" + e_lfanew = 0x40 */
    ram[pe_pa] = 'M';
    ram[pe_pa + 1] = 'Z';
    mock_write_u32(ram, pe_pa + 0x3c, 0x40);
    /* PE signature "PE\0\0" */
    memcpy(ram + pe_pa + 0x40, "PE\0\0", 4);
    /* File header (at +0x44, 20 bytes): NumberOfSections = 1, SizeOfOptionalHeader = 0xf0 */
    uint16_t nsec = 1, optsz = 0xf0;
    memcpy(ram + pe_pa + 0x44 + 2, &nsec, 2);
    memcpy(ram + pe_pa + 0x44 + 16, &optsz, 2);
    /* Optional header PE32+ (at +0x58): Magic = 0x20b, SizeOfImage = 0x4000 */
    uint16_t magic = 0x20b;
    memcpy(ram + pe_pa + 0x58, &magic, 2);
    mock_write_u32(ram, pe_pa + 0x58 + 56, 0x4000);
    /* Section header #0 (at +0x148, 40 bytes): ".data", VirtualSize=0x1000, VirtualAddress=kdbg_rva, SizeOfRawData=0x1000, PtrToRawData=kdbg_rva */
    memcpy(ram + pe_pa + 0x148, ".data", 5);
    mock_write_u32(ram, pe_pa + 0x148 + 8, 0x1000);
    mock_write_u32(ram, pe_pa + 0x148 + 12, (uint32_t)kdbg_rva);
    mock_write_u32(ram, pe_pa + 0x148 + 16, 0x1000);
    mock_write_u32(ram, pe_pa + 0x148 + 20, (uint32_t)kdbg_rva);
    /* Plain 64-bit KDBG block at pe_pa + kdbg_rva:
     * At +0x0c: 00 f8 ff ff "KDBG", at +0x18 (sizeof DBGKD_DEBUG_DATA_HEADER64): KernBase */
    addr_t blk = pe_pa + kdbg_rva;
    memcpy(ram + blk + 0x0c, "\x00\xf8\xff\xffKDBG", 8);
    mock_write_u64(ram, blk + 0x18, kernbase_va);
}

START_TEST(test_windows_kdbg_init_all_methods)
{
    size_t ram_sz = 256 * 1024;
    uint8_t *ram = g_malloc0(ram_sz);
    vmi_instance_t vmi = make_mock_vmi(ram, ram_sz, VMI_PM_IA32E, VMI_OS_WINDOWS);
    vmi->max_physical_address = ram_sz;
    vmi->num_vcpus = 1;
    vmi->driver.get_vcpureg_ptr = mock_kdbg_get_vcpureg;

    windows_instance_t win = g_malloc0(sizeof(*win));
    vmi->os_data = win;

    const addr_t kbase_pa = 0x10000;
    const addr_t kbase_va = 0xfffff80000010000ULL;
    const addr_t kdbg_rva = 0x1000;
    map_ia32e_4kb(ram, 0x2000, 0x3000, 0x4000, 0x5000, kbase_va, kbase_pa);
    map_ia32e_4kb(ram, 0x2000, 0x3000, 0x4000, 0x5000, kbase_va + kdbg_rva, kbase_pa + kdbg_rva);
    build_minimal_pe64_with_kdbg(ram, kbase_pa, kdbg_rva, kbase_va);

    g_kdbg_cr3 = 0x2000;
    g_kdbg_gs = kbase_va + 0x2000;
    g_kdbg_rip = kbase_va;
    vmi->kpgd = 0x2000;

    /* 1. Direct config path: kdbg_va + kdbg_offset + ntoskrnl with VMI_PM_UNKNOWN */
    win->kdbg_va = kbase_va + kdbg_rva;
    win->kdbg_offset = kdbg_rva;
    win->ntoskrnl = kbase_pa;
    vmi->page_mode = VMI_PM_UNKNOWN;
    ck_assert_int_eq(init_from_kdbg(vmi), VMI_SUCCESS);
    ck_assert_uint_eq(win->ntoskrnl_va, kbase_va);

    /* 2. Config path: ntoskrnl + kdbg_offset (exercises Bug #16 fix) */
    vmi->page_mode = VMI_PM_IA32E;
    win->kdbg_va = 0;
    win->ntoskrnl_va = 0;
    win->ntoskrnl = kbase_pa;
    win->kdbg_offset = kdbg_rva;
    ck_assert_int_eq(init_from_kdbg(vmi), VMI_SUCCESS);
    ck_assert_uint_eq(win->kdbg_va, kbase_va + kdbg_rva);

    /* 3. Config path: kdbg_va only (via windows_kdbg_lookup) */
    win->kdbg_offset = 0;
    win->ntoskrnl = 0;
    win->ntoskrnl_va = 0;
    ck_assert_int_eq(init_from_kdbg(vmi), VMI_SUCCESS);
    ck_assert_uint_eq(win->kdbg_offset, kdbg_rva);

    /* 4a. Instant method VMI_FILE early-return */
    vmi->mode = VMI_FILE;
    win->kdbg_va = 0;
    win->ntoskrnl = 0;
    win->ntoskrnl_va = 0;
    win->kdbg_offset = kdbg_rva;
    win->kpcr_offset = 0x2000;
    (void)init_from_kdbg(vmi);
    vmi->mode = VMI_XEN;
    /* 4. Instant method via GS_BASE + kpcr_offset */
    win->kdbg_va = 0;
    win->ntoskrnl = 0;
    win->ntoskrnl_va = 0;
    win->kdbg_offset = kdbg_rva;
    win->kpcr_offset = 0x2000;
    (void)init_from_kdbg(vmi);

    /* 5. Faster method via find_kernel_vcpu + find_kdbg_in_sections */
    win->kdbg_va = 0;
    win->ntoskrnl = 0;
    win->ntoskrnl_va = 0;
    win->kdbg_offset = 0;
    win->kpcr_offset = 0;
    (void)init_from_kdbg(vmi);

    /* 6. Force find_ntoskrnl_physical_scan (RIP not in kernel) */
    g_kdbg_rip = 0x400000;
    vmi->num_vcpus = 0;
    win->kdbg_va = 0;
    win->ntoskrnl = 0;
    win->ntoskrnl_va = 0;
    (void)init_from_kdbg(vmi);

    /* 7. Force find_kdbg_address_fast (wipe PE header so faster fails, keep KDBG tag) */
    memset(ram + kbase_pa, 0, 0x200);
    g_kdbg_rip = 0x400000;
    win->kdbg_va = 0;
    win->ntoskrnl = 0;
    win->ntoskrnl_va = 0;
    (void)init_from_kdbg(vmi);

    /* 8. NULL os_data check */
    g_free(win);
    vmi->os_data = NULL;
    ck_assert_int_eq(init_from_kdbg(vmi), VMI_FAILURE);

    free_mock_vmi(vmi);
    g_free(ram);
}
END_TEST


START_TEST(test_windows_kdbg_physical_scan)
{
    /* find_ntoskrnl_physical_scan scans starting at 0x200000 (2MB) */
    size_t ram_sz = 0x210000;
    uint8_t *ram = g_malloc0(ram_sz);
    vmi_instance_t vmi = make_mock_vmi(ram, ram_sz, VMI_PM_IA32E, VMI_OS_WINDOWS);
    vmi->max_physical_address = ram_sz;
    vmi->num_vcpus = 0; /* force find_kernel_vcpu failure -> physical scan */
    vmi->driver.get_vcpureg_ptr = mock_kdbg_get_vcpureg;

    windows_instance_t win = g_malloc0(sizeof(*win));
    vmi->os_data = win;

    const addr_t kbase_pa = 0x200000;
    const addr_t kbase_va = 0xfffff80000200000ULL;
    const addr_t kdbg_rva = 0x1000;
    build_minimal_pe64_with_kdbg(ram, kbase_pa, kdbg_rva, kbase_va);

    /* Add PE32+ DataDirectory[0] (Export) at optional header + 0x70 = kbase_pa + 0x58 + 0x70 */
    mock_write_u32(ram, kbase_pa + 0x58 + 0x70, 0x2000); /* Export RVA */
    mock_write_u32(ram, kbase_pa + 0x58 + 0x74, 0x100);  /* Export Size */
    /* struct export_table.name is at offset 0x0c */
    mock_write_u32(ram, kbase_pa + 0x2000 + 0x0c, 0x2080);
    memcpy(ram + kbase_pa + 0x2080, "ntoskrnl.exe", 13);

    g_kdbg_cr3 = 0x1000;
    g_kdbg_gs = 0;
    g_kdbg_rip = 0;
    vmi->kpgd = 0x1000;

    /* Run find_kdbg_address_faster -> find_ntoskrnl_physical_scan -> find_kdbg_in_sections */
    (void)init_from_kdbg(vmi);

    /* Also cover find_kdbg_in_sections when KDBG tag is absent (kdbg_locate_encoded branch) */
    memset(ram + kbase_pa + kdbg_rva, 0, 0x40);
    win->kdbg_va = 0;
    win->ntoskrnl = 0;
    win->ntoskrnl_va = 0;
    (void)init_from_kdbg(vmi);

    /* Also cover find_kdbg_in_sections skipping size_of_raw_data == 0 */
    mock_write_u32(ram, kbase_pa + 0x148 + 16, 0);
    win->kdbg_va = 0;
    win->ntoskrnl = 0;
    win->ntoskrnl_va = 0;
    (void)init_from_kdbg(vmi);

    /* Also exercise non-matching KernBase in find_kdbg_in_sections */
    mock_write_u64(ram, kbase_pa + kdbg_rva + 0x18, 0xfffff80000999000ULL);
    win->kdbg_va = 0;
    win->ntoskrnl = 0;
    win->ntoskrnl_va = 0;
    (void)init_from_kdbg(vmi);

    g_free(win);
    vmi->os_data = NULL;
    free_mock_vmi(vmi);
    g_free(ram);
}
END_TEST


START_TEST(test_windows_core_and_kdbg_gaps)
{
    size_t ram_sz = 0x220000;
    uint8_t *ram = g_malloc0(ram_sz);
    vmi_instance_t vmi = make_mock_vmi(ram, ram_sz, VMI_PM_IA32E, VMI_OS_UNKNOWN);
    g_free(vmi->os_interface);
    vmi->os_interface = NULL;
    vmi->max_physical_address = ram_sz;
    vmi->num_vcpus = 1;
    vmi->driver.get_vcpureg_ptr = mock_win_get_vcpureg;

    /* 1. Trigger find_page_mode via windows_init + init_from_kdbg with VMI_PM_UNKNOWN
     *    and win_kdvb + win_kdbg + win_ntoskrnl + win_pdbase */
    const addr_t kbase_pa = 0x200000;
    const addr_t kbase_va = 0xfffff80000200000ULL;
    const addr_t kdbg_rva = 0x1000;
    map_ia32e_4kb(ram, 0x2000, 0x3000, 0x4000, 0x5000, kbase_va, kbase_pa);
    map_ia32e_4kb(ram, 0x2000, 0x3000, 0x4000, 0x5000, kbase_va + kdbg_rva, kbase_pa + kdbg_rva);
    build_minimal_pe64_with_kdbg(ram, kbase_pa, kdbg_rva, kbase_va);
    /* Add a second section (.text) before .data so find_kdbg_in_sections skips non-.data */
    {
        uint16_t nsec = 2;
        memcpy(ram + kbase_pa + 0x44 + 2, &nsec, 2);
        /* Move existing .data header from +0x148 to +0x148+40 */
        memcpy(ram + kbase_pa + 0x148 + 40, ram + kbase_pa + 0x148, 40);
        memset(ram + kbase_pa + 0x148, 0, 40);
        memcpy(ram + kbase_pa + 0x148, ".text", 5);
        mock_write_u32(ram, kbase_pa + 0x148 + 8, 0x1000);
        mock_write_u32(ram, kbase_pa + 0x148 + 12, 0x500);
        mock_write_u32(ram, kbase_pa + 0x148 + 16, 0x500);
        mock_write_u32(ram, kbase_pa + 0x148 + 20, 0x500);
    }

    uint64_t o_kdvb = kbase_va + kdbg_rva, o_kdbg = kdbg_rva, o_nk = kbase_pa, o_pdb = 0x28;
    GHashTable *cfg = g_hash_table_new(g_str_hash, g_str_equal);
    g_hash_table_insert(cfg, "win_kdvb", &o_kdvb);
    g_hash_table_insert(cfg, "win_kdbg", &o_kdbg);
    g_hash_table_insert(cfg, "win_ntoskrnl", &o_nk);
    g_hash_table_insert(cfg, "win_pdbase", &o_pdb);

    g_win_cr3 = 0x2000;
    g_win_fail_cr3 = 0;
    vmi->kpgd = 0x2000;
    vmi->page_mode = VMI_PM_UNKNOWN;
    (void)windows_init(vmi, cfg);
    ck_assert_int_eq(vmi->page_mode, VMI_PM_IA32E);

    if (vmi->os_interface && vmi->os_interface->os_teardown)
        vmi->os_interface->os_teardown(vmi);
    g_free(vmi->os_interface);
    vmi->os_interface = NULL;

    /* 2. windows_init with CR3 failing (hits get_vcpu_kernel_cr3 failure branch) */
    g_win_fail_cr3 = 1;
    vmi->kpgd = 0;
    vmi->page_mode = VMI_PM_IA32E;
    (void)windows_init(vmi, cfg);
    g_win_fail_cr3 = 0;

    if (vmi->os_interface && vmi->os_interface->os_teardown)
        vmi->os_interface->os_teardown(vmi);
    g_free(vmi->os_interface);
    vmi->os_interface = NULL;

    /* 3. windows_init with minimal Rekall profile missing _MMPTE_SOFTWARE (hits windows_init_pte error paths) */
    const char *min_json =
        "{\"$METADATA\": {\"ProfileClass\": \"Windows\", \"Type\": \"Profile\"},"
        " \"$STRUCTS\": {\"_KPROCESS\": [512, {\"DirectoryTableBase\": [40, [\"unsigned long long\"]]}]},"
        " \"$CONSTANTS\": {}}";
    char *min_path = write_temp_fixture(".mjson", min_json, strlen(min_json));
    ck_assert(json_profile_init(vmi, min_path));
    vmi->kpgd = 0x2000;
    vmi->page_mode = VMI_PM_PAE; /* also covers FS_BASE branch in init_from_json_profile */
    (void)windows_init(vmi, cfg);
    json_profile_destroy(vmi);
    unlink(min_path);
    g_free(min_path);

    if (vmi->os_interface && vmi->os_interface->os_teardown)
        vmi->os_interface->os_teardown(vmi);
    g_free(vmi->os_interface);
    vmi->os_interface = NULL;

    /* 4. find_kdbg_address_instant FS_BASE branch + find_kdbg_address_faster vCPU-0 hit */
    vmi->driver.get_vcpureg_ptr = mock_kdbg_get_vcpureg;
    g_kdbg_cr3 = 0x2000;
    g_kdbg_gs = 0x80003000;
    g_kdbg_rip = kbase_va;
    vmi->kpgd = 0x2000;
    vmi->page_mode = VMI_PM_LEGACY;
    windows_instance_t win = g_malloc0(sizeof(*win));
    win->kdbg_offset = kdbg_rva;
    win->kpcr_offset = 0x2000;
    vmi->os_data = win;
    (void)init_from_kdbg(vmi);

    /* find_kdbg_address_faster with live kernel vCPU 0 + mapped GS_BASE + export table */
    map_ia32e_4kb(ram, 0x2000, 0x3000, 0x4000, 0x5000, kbase_va + 0x2000, kbase_pa + 0x2000);
    mock_write_u32(ram, kbase_pa + 0x58 + 0x70, 0x2000);
    mock_write_u32(ram, kbase_pa + 0x58 + 0x74, 0x100);
    mock_write_u32(ram, kbase_pa + 0x2000 + 0x0c, 0x2080);
    memcpy(ram + kbase_pa + 0x2080, "ntoskrnl.exe", 13);
    vmi->page_mode = VMI_PM_IA32E;
    vmi->num_vcpus = 1;
    win->kdbg_offset = 0;
    win->kpcr_offset = 0;
    win->kdbg_va = 0;
    win->ntoskrnl = 0;
    win->ntoskrnl_va = 0;
    g_kdbg_gs = kbase_va + 0x2000;
    g_kdbg_rip = kbase_va;
    (void)init_from_kdbg(vmi);

    /* Also cover find_kdbg_in_sections when KDBG tag is absent (kdbg_locate_encoded branch) */
    memset(ram + kbase_pa + kdbg_rva, 0, 0x40);
    win->kdbg_va = 0;
    win->ntoskrnl = 0;
    win->ntoskrnl_va = 0;
    (void)init_from_kdbg(vmi);

    /* Also cover find_kdbg_in_sections skipping non-.data section */
    mock_write_u32(ram, kbase_pa + 0x148 + 40 + 16, 0); /* size_of_raw_data = 0 */
    win->kdbg_va = 0;
    win->ntoskrnl = 0;
    win->ntoskrnl_va = 0;
    (void)init_from_kdbg(vmi);

    g_free(win);
    vmi->os_data = NULL;
    g_hash_table_destroy(cfg);
    free_mock_vmi(vmi);
    g_free(ram);
}
END_TEST

TCase *windows_offline_tcase(void)
{
    TCase *tc = tcase_create("LibVMI Windows Offline");
    tcase_add_test(tc, test_kdbg_symbol_offset_all);
    tcase_add_test(tc, test_peparse_idd_and_exports);
    tcase_add_test(tc, test_eprocess_list_search_synthetic);
    tcase_add_test(tc, test_windows_config_ghashtable_all);
    tcase_add_test(tc, test_windows_get_offset_all);
    tcase_add_test(tc, test_windows_get_ntoskrnl_base_scan);
    tcase_add_test(tc, test_windows_find_eprocess_scan);
    tcase_add_test(tc, test_windows_init_full_json);
    tcase_add_test(tc, test_windows_kdbg_init_all_methods);
    tcase_add_test(tc, test_windows_kdbg_physical_scan);
    tcase_add_test(tc, test_windows_core_and_kdbg_gaps);
    return tc;
}
