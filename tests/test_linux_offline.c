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
#include <unistd.h>
#include <elf.h>
#include <libvmi/libvmi.h>
#include <libvmi/os/linux/linux.h>
#include "check_tests.h"
#include "test_helpers.h"

#define RAM_SIZE (64 * 1024)
#define BASE_PA  0x1000

static uint32_t calc_gnu_hash(const char *name)
{
    uint32_t h = 5381;
    for (const unsigned char *s = (const unsigned char *)name; *s; s++)
        h = (h << 5) + h + *s;
    return h;
}

static uint32_t calc_elf_hash(const char *name)
{
    uint32_t h = 0, g;
    while (*name) {
        h = (h << 4) + (unsigned char)*name++;
        g = h & 0xf0000000U;
        if (g)
            h ^= g >> 24;
        h &= ~g;
    }
    return h;
}

/* Build a minimal 64-bit ELF in ram at BASE_PA with both DT_GNU_HASH and DT_HASH */
static void build_synthetic_elf64(uint8_t *ram, bool include_gnu_hash, bool include_sysv_hash)
{
    Elf64_Ehdr eh;
    memset(&eh, 0, sizeof(eh));
    memcpy(eh.e_ident, ELFMAG, SELFMAG);
    eh.e_ident[EI_CLASS] = ELFCLASS64;
    eh.e_ident[EI_DATA] = ELFDATA2LSB;
    eh.e_ident[EI_VERSION] = EV_CURRENT;
    eh.e_type = ET_DYN;
    eh.e_machine = EM_X86_64;
    eh.e_version = EV_CURRENT;
    eh.e_phoff = sizeof(Elf64_Ehdr);
    eh.e_phentsize = sizeof(Elf64_Phdr);
    eh.e_phnum = 2;
    memcpy(ram + BASE_PA, &eh, sizeof(eh));

    /* PT_LOAD (offset 0 -> vaddr 0) */
    Elf64_Phdr ph[2];
    memset(ph, 0, sizeof(ph));
    ph[0].p_type = PT_LOAD;
    ph[0].p_offset = 0;
    ph[0].p_vaddr = 0;
    ph[0].p_filesz = 0x4000;
    ph[0].p_memsz = 0x4000;

    /* PT_DYNAMIC at offset 0x200 */
    const addr_t dyn_off = 0x200;
    ph[1].p_type = PT_DYNAMIC;
    ph[1].p_offset = dyn_off;
    ph[1].p_vaddr = dyn_off;
    ph[1].p_filesz = 0x100;
    ph[1].p_memsz = 0x100;
    memcpy(ram + BASE_PA + sizeof(Elf64_Ehdr), ph, sizeof(ph));

    const addr_t str_off  = 0x400;
    const addr_t sym_off  = 0x500;
    const addr_t hash_off = 0x600;
    const addr_t gh_off   = 0x700;

    /* String table: "\0foo_sym\0bar_sym\0" */
    const char strtab[] = "\0foo_sym\0bar_sym\0";
    memcpy(ram + BASE_PA + str_off, strtab, sizeof(strtab));

    /* Symbol table: STN_UNDEF, foo_sym (rva 0x1234), bar_sym (rva 0x5678) */
    Elf64_Sym syms[3];
    memset(syms, 0, sizeof(syms));
    syms[1].st_name = 1;
    syms[1].st_value = 0x1234;
    syms[1].st_size = 16;
    syms[2].st_name = 9;
    syms[2].st_value = 0x5678;
    syms[2].st_size = 16;
    memcpy(ram + BASE_PA + sym_off, syms, sizeof(syms));

    /* SysV hash table: nbucket=1, nchain=3 */
    uint32_t sysv_h[6] = { 1, 3, 1, 0, 2, 0 };
    (void)calc_elf_hash;
    memcpy(ram + BASE_PA + hash_off, sysv_h, sizeof(sysv_h));

    /* GNU hash table: nbuckets=1, symoffset=1, bloom_size=1, bloom_shift=1 */
    uint32_t gh_hdr[4] = { 1, 1, 1, 1 };
    memcpy(ram + BASE_PA + gh_off, gh_hdr, sizeof(gh_hdr));
    uint64_t bloom = ~0ULL; /* match all bits */
    memcpy(ram + BASE_PA + gh_off + 16, &bloom, sizeof(bloom));
    uint32_t bucket = 1; /* starts at sym index 1 */
    memcpy(ram + BASE_PA + gh_off + 24, &bucket, sizeof(bucket));
    uint32_t chains[2] = {
        calc_gnu_hash("foo_sym") & ~1U,
        calc_gnu_hash("bar_sym") | 1U
    };
    memcpy(ram + BASE_PA + gh_off + 28, chains, sizeof(chains));

    /* Dynamic entries */
    Elf64_Dyn dyn[8];
    memset(dyn, 0, sizeof(dyn));
    int i = 0;
    dyn[i].d_tag = DT_STRTAB;
    dyn[i].d_un.d_ptr = BASE_PA + str_off;
    i++;
    dyn[i].d_tag = DT_SYMTAB;
    dyn[i].d_un.d_ptr = BASE_PA + sym_off;
    i++;
    if (include_sysv_hash) {
        dyn[i].d_tag = DT_HASH;
        dyn[i].d_un.d_ptr = BASE_PA + hash_off;
        i++;
    }
    if (include_gnu_hash) {
        dyn[i].d_tag = DT_GNU_HASH;
        dyn[i].d_un.d_ptr = BASE_PA + gh_off;
        i++;
    }
    dyn[i].d_tag = DT_NULL;
    dyn[i].d_un.d_val = 0;
    i++;
    memcpy(ram + BASE_PA + dyn_off, dyn, sizeof(Elf64_Dyn) * (size_t)i);
}

START_TEST(test_linux_elfparse_gnu_and_sysv)
{
    uint8_t *ram = g_malloc0(RAM_SIZE);
    vmi_instance_t vmi = make_mock_vmi(ram, RAM_SIZE, VMI_PM_IA32E, VMI_OS_LINUX);
    ACCESS_CONTEXT(ctx, .translate_mechanism = VMI_TM_NONE, .addr = BASE_PA);

    /* Both GNU hash and SysV hash */
    build_synthetic_elf64(ram, true, true);
    addr_t rva = 0;
    ck_assert_int_eq(linux_export_to_rva(vmi, &ctx, "foo_sym", &rva), VMI_SUCCESS);
    ck_assert_uint_eq(rva, 0x1234);
    ck_assert_int_eq(linux_export_to_rva(vmi, &ctx, "bar_sym", &rva), VMI_SUCCESS);
    ck_assert_uint_eq(rva, 0x5678);
    ck_assert_int_eq(linux_export_to_rva(vmi, &ctx, "missing_sym", &rva), VMI_FAILURE);

    char *sym = linux_rva_to_export(vmi, 0x1234, &ctx);
    ck_assert_ptr_nonnull(sym);
    ck_assert_str_eq(sym, "foo_sym");
    free(sym);

    /* SysV hash only */
    memset(ram, 0, RAM_SIZE);
    build_synthetic_elf64(ram, false, true);
    ck_assert_int_eq(linux_export_to_rva(vmi, &ctx, "bar_sym", &rva), VMI_SUCCESS);
    ck_assert_uint_eq(rva, 0x5678);
    ck_assert_int_eq(linux_export_to_rva(vmi, &ctx, "no_such", &rva), VMI_FAILURE);

    sym = linux_rva_to_export(vmi, 0x5678, &ctx);
    ck_assert_ptr_nonnull(sym);
    ck_assert_str_eq(sym, "bar_sym");
    free(sym);

    /* Invalid ELF magic */
    memset(ram, 0, RAM_SIZE);
    ck_assert_int_eq(linux_export_to_rva(vmi, &ctx, "foo_sym", &rva), VMI_FAILURE);
    ck_assert_ptr_null(linux_rva_to_export(vmi, 0x1234, &ctx));

    free_mock_vmi(vmi);
    g_free(ram);
}
END_TEST

START_TEST(test_linux_system_map_addr_to_sym)
{
    const char *sysmap_content =
        "shortline\nffffffff81000000 T _text\n"
        "ffffffff81001000 T startup_64\n"
        "ffffffff81002000 D init_task\n"
        "malformed line\n"
        "ffffffff81003000 t helper_fn\n";
    char *path = write_temp_fixture(".map", sysmap_content, strlen(sysmap_content));
    ck_assert_ptr_nonnull(path);

    uint8_t *ram = g_malloc0(RAM_SIZE);
    vmi_instance_t vmi = make_mock_vmi(ram, RAM_SIZE, VMI_PM_IA32E, VMI_OS_LINUX);
    linux_instance_t li = g_malloc0(sizeof(struct linux_instance));
    li->sysmap = g_strdup(path);
    li->kaslr_offset = 0;
    vmi->os_data = li;

    ACCESS_CONTEXT(ctx, .translate_mechanism = VMI_TM_PROCESS_PID, .pid = 0);
    char *sym = linux_system_map_address_to_symbol(vmi, 0xffffffff81001000ULL, &ctx);
    ck_assert_ptr_nonnull(sym);
    ck_assert_str_eq(sym, "startup_64");
    free(sym);

    /* Missing / out of range */
    ck_assert_ptr_null(linux_system_map_address_to_symbol(vmi, 0xffffffffdeadbeefULL, &ctx));

    /* Non-zero PID rejected */
    ACCESS_CONTEXT(bad_pid, .translate_mechanism = VMI_TM_PROCESS_PID, .pid = 5);
    ck_assert_ptr_null(linux_system_map_address_to_symbol(vmi, 0xffffffff81001000ULL, &bad_pid));

    /* VMI_TM_NONE rejected */
    ACCESS_CONTEXT(bad_tm, .translate_mechanism = VMI_TM_NONE);
    ck_assert_ptr_null(linux_system_map_address_to_symbol(vmi, 0xffffffff81001000ULL, &bad_tm));

    /* With KASLR offset */
    li->kaslr_offset = 0x1000000ULL;
    sym = linux_system_map_address_to_symbol(vmi, 0xffffffff82002000ULL, &ctx);
    ck_assert_ptr_nonnull(sym);
    ck_assert_str_eq(sym, "init_task");
    free(sym);

    /* NULL os_data safety check */
    g_free(li->sysmap);
    g_free(li);
    vmi->os_data = NULL;
    ck_assert_ptr_null(linux_system_map_address_to_symbol(vmi, 0xffffffff81001000ULL, &ctx));

    free_mock_vmi(vmi);
    g_free(ram);
    unlink(path);
    g_free(path);
}
END_TEST

static const char *LINUX_CFG_KEYS[] = {
    "sysmap",
    "linux_tasks",
    "linux_mm",
    "linux_pid",
    "linux_name",
    "linux_pgd",
    "linux_init_task",
    "linux_kaslr",
    "kpgd",
};

extern void linux_read_config_ghashtable_entries(char *key, gpointer value, vmi_instance_t vmi);

START_TEST(test_linux_config_ghashtable_all)
{
    uint8_t *ram = g_malloc0(16 * 1024);
    vmi_instance_t vmi = make_mock_vmi(ram, 16 * 1024, VMI_PM_IA32E, VMI_OS_LINUX);
    linux_instance_t li = g_malloc0(sizeof(struct linux_instance));
    vmi->os_data = li;

    addr_t dummy_val = 0x123;
    char *str_val = "/tmp/dummy.map";
    size_t n = sizeof(LINUX_CFG_KEYS) / sizeof(LINUX_CFG_KEYS[0]);
    for (size_t i = 0; i < n; i++) {
        gpointer v = (strcmp(LINUX_CFG_KEYS[i], "sysmap") == 0) ? (gpointer)str_val : (gpointer)&dummy_val;
        linux_read_config_ghashtable_entries((char *)LINUX_CFG_KEYS[i], v, vmi);
    }
    linux_read_config_ghashtable_entries("unknown_key", &dummy_val, vmi);

    free(li->sysmap);
    free_mock_vmi(vmi);
    g_free(ram);
}
END_TEST


extern status_t linux_init(vmi_instance_t vmi, GHashTable *config);

static status_t mock_get_vcpureg_fail(vmi_instance_t vmi, uint64_t *val, reg_t reg, unsigned long vcpu)
{
    (void)vmi;
    (void)val;
    (void)reg;
    (void)vcpu;
    return VMI_FAILURE;
}

START_TEST(test_linux_init_and_kaslr)
{
    size_t ram_sz = 256 * 1024;
    uint8_t *ram = g_malloc0(ram_sz);
    vmi_instance_t vmi = make_mock_vmi(ram, ram_sz, VMI_PM_IA32E, VMI_OS_UNKNOWN);

    /* Minimal Rekall JSON profile with required Linux structs and init_task */
    const char *rekall =
        "{\"$METADATA\": {\"ProfileClass\": \"Linux\", \"Type\": \"Profile\"},"
        " \"$STRUCTS\": {"
        "  \"task_struct\": [512, {"
        "   \"tasks\": [0x10, [\"list_head\"]],"
        "   \"mm\": [0x20, [\"pointer\", [\"mm_struct\"]]],"
        "   \"pid\": [0x30, [\"int\"]],"
        "   \"comm\": [0x40, [\"array\", 16, [\"char\"]]]"
        "  }],"
        "  \"mm_struct\": [64, {\"pgd\": [0x08, [\"pointer\", [\"pgd_t\"]]}]}"
        " },"
        " \"$CONSTANTS\": {\"init_task\": 18446744071578849280}}";
    /* 18446744071578849280 == 0xffffffff81001000 */
    char *json_path = write_temp_fixture(".json", rekall, strlen(rekall));

    /* Map 0xffffffff81001000 -> PA 0x10000 in IA32E page tables at PML4=0x2000 */
    map_ia32e_4kb(ram, 0x2000, 0x3000, 0x4000, 0x5000, 0xffffffff81001000ULL, 0x10000);
    /* Populate synthetic init_task (swapper/0) at PA 0x10000 */
    mock_write_u64(ram, 0x10000 + 0x10, 0xffffffff81001010ULL); /* tasks->next points to itself */
    mock_write_u64(ram, 0x10000 + 0x20, 0);                     /* mm = NULL (kernel task) */
    mock_write_u32(ram, 0x10000 + 0x30, 0);                     /* pid = 0 */
    memcpy(ram + 0x10000 + 0x40, "swapper", 8);                 /* comm = "swapper" */

    /* System.map with init_task */
    const char *sysmap = "ffffffff81001000 D init_task\n";
    char *map_path = write_temp_fixture(".map", sysmap, strlen(sysmap));

    uint64_t o_tasks = 0x10, o_mm = 0x20, o_pid = 0x30, o_name = 0x40, o_pgd = 0x08;
    GHashTable *cfg = g_hash_table_new(g_str_hash, g_str_equal);
    g_hash_table_insert(cfg, "sysmap", map_path);
    g_hash_table_insert(cfg, "linux_tasks", &o_tasks);
    g_hash_table_insert(cfg, "linux_mm", &o_mm);
    g_hash_table_insert(cfg, "linux_pid", &o_pid);
    g_hash_table_insert(cfg, "linux_name", &o_name);
    g_hash_table_insert(cfg, "linux_pgd", &o_pgd);
    vmi->kpgd = 0x2000;
    vmi->init_task = 0;

    g_free(vmi->os_interface);
    vmi->os_interface = NULL;

    /* NULL config check */
    ck_assert_int_eq(linux_init(vmi, NULL), VMI_FAILURE);

    /* Full linux_init via sysmap + direct init_kaslr hit */
    ck_assert_int_eq(linux_init(vmi, cfg), VMI_SUCCESS);
    ck_assert_int_eq(((linux_instance_t)vmi->os_data)->kaslr_offset, 0);
    /* Also verify get_symbol_row handles a line with too few columns */
    char *badmap = write_temp_fixture(".bmap", "badline_no_spaces\n", 18);
    char *saved = ((linux_instance_t)vmi->os_data)->sysmap;
    ((linux_instance_t)vmi->os_data)->sysmap = badmap;
    addr_t dummy = 0;
    ck_assert_int_eq(vmi->os_interface->os_ksym2v(vmi, "init_task", NULL, &dummy), VMI_FAILURE);
    ((linux_instance_t)vmi->os_data)->sysmap = saved;
    unlink(badmap);
    g_free(badmap);

    /* Trigger get_kaslr_offset_ia32e fallback + vmi_get_va_pages fallback */
    vmi->init_task = 0xffffffff81002000ULL;
    ((linux_instance_t)vmi->os_data)->kaslr_offset = 0;
    /* Re-init with shifted VA so init_task_kaslr_test misses first, hits via scan */
    vmi->os_interface->os_teardown(vmi);
    g_free(vmi->os_interface);
    vmi->os_interface = NULL;
    g_free(vmi->os_data);
    vmi->os_data = NULL;
    vmi->init_task = 0xffffffff81002000ULL;
    vmi->kpgd = 0x2000;
    (void)linux_init(vmi, cfg);

    /* Clean up */
    g_hash_table_destroy(cfg);
    if (vmi->os_interface && vmi->os_interface->os_teardown)
        vmi->os_interface->os_teardown(vmi);
    g_free(vmi->os_interface);
    vmi->os_interface = NULL;
    g_free(vmi->os_data);
    vmi->os_data = NULL;
    free_mock_vmi(vmi);
    g_free(ram);
    unlink(json_path);
    g_free(json_path);
    unlink(map_path);
    g_free(map_path);
}
END_TEST

START_TEST(test_linux_filemode_init)
{
    size_t ram_sz = 128 * 1024;
    uint8_t *ram = g_malloc0(ram_sz);
    vmi_instance_t vmi = make_mock_vmi(ram, ram_sz, VMI_PM_UNKNOWN, VMI_OS_UNKNOWN);
    g_free(vmi->os_interface);
    vmi->os_interface = NULL;
    vmi->driver.get_vcpureg_ptr = mock_get_vcpureg_fail;

    /* 32-bit nopae: phys_startup_32=0x1000, startup_32=0xc0001000, boundary=0xc0000000 */
    /* swapper_pg_dir=0xc0002000 -> PA 0x2000 */
    map_nopae_4kb(ram, 0x2000, 0x3000, 0xc0001000ULL, 0x1000);
    /* init_task at 0xc0004000 -> PA 0x4000 */
    map_nopae_4kb(ram, 0x2000, 0x3000, 0xc0004000ULL, 0x4000);
    mock_write_u32(ram, 0x4000 + 0x10, 0xc0004010U);
    mock_write_u32(ram, 0x4000 + 0x20, 0);
    mock_write_u32(ram, 0x4000 + 0x30, 0);
    memcpy(ram + 0x4000 + 0x40, "swapper", 8);

    const char *sysmap32 =
        "00001000 A phys_startup_32\n"
        "c0001000 T startup_32\n"
        "c0002000 D swapper_pg_dir\n"
        "c0004000 D init_task\n";
    char *map_path = write_temp_fixture(".map", sysmap32, strlen(sysmap32));

    uint64_t o_tasks = 0x10, o_mm = 0x20, o_pid = 0x30, o_name = 0x40;
    GHashTable *cfg = g_hash_table_new(g_str_hash, g_str_equal);
    g_hash_table_insert(cfg, "sysmap", map_path);
    g_hash_table_insert(cfg, "linux_tasks", &o_tasks);
    g_hash_table_insert(cfg, "linux_mm", &o_mm);
    g_hash_table_insert(cfg, "linux_pid", &o_pid);
    g_hash_table_insert(cfg, "linux_name", &o_name);
    vmi->kpgd = 0;
    vmi->init_task = 0;
    vmi->max_physical_address = ram_sz;

    /* Verify nopae lookup directly before calling linux_init */
    addr_t test_pa = 0;
    vmi->page_mode = VMI_PM_LEGACY;
    ck_assert_int_eq(vmi_pagetable_lookup(vmi, 0x2000, 0xc0001000ULL, &test_pa), VMI_SUCCESS);
    ck_assert_uint_eq(test_pa, 0x1000);
    vmi->page_mode = VMI_PM_UNKNOWN;

    /* Call linux_init with get_vcpureg failing -> triggers linux_filemode_init */
    status_t li_rc = linux_init(vmi, cfg);
    /* Re-run with explicit VMI_PM_LEGACY to exercise that branch of linux_filemode_32bit_init */
    if (vmi->os_interface && vmi->os_interface->os_teardown)
        vmi->os_interface->os_teardown(vmi);
    g_free(vmi->os_interface);
    vmi->os_interface = NULL;
    vmi->kpgd = 0;
    vmi->init_task = 0;
    vmi->page_mode = VMI_PM_LEGACY;
    (void)linux_init(vmi, cfg);
    ck_assert_msg(li_rc == VMI_SUCCESS || vmi->kpgd == 0x2000,
                  "li_rc=%d kpgd=0x%lx pm=%d", li_rc, (unsigned long)vmi->kpgd, (int)vmi->page_mode);

    /* Also exercise failure/boundary-guess path with empty swapper_pg_dir */
    if (vmi->os_interface && vmi->os_interface->os_teardown)
        vmi->os_interface->os_teardown(vmi);
    g_free(vmi->os_interface);
    vmi->os_interface = NULL;
    g_free(vmi->os_data);
    vmi->os_data = NULL;
    memset(ram, 0, ram_sz);
    vmi->kpgd = 0;
    vmi->page_mode = VMI_PM_UNKNOWN;
    ck_assert_int_eq(linux_init(vmi, cfg), VMI_FAILURE);

    g_hash_table_destroy(cfg);
    g_free(vmi->os_data);
    vmi->os_data = NULL;
    free_mock_vmi(vmi);
    g_free(ram);
    unlink(map_path);
    g_free(map_path);
}
END_TEST


START_TEST(test_linux_filemode_init_64bit_and_pae)
{
    size_t ram_sz = 128 * 1024;
    uint8_t *ram = g_malloc0(ram_sz);
    vmi_instance_t vmi = make_mock_vmi(ram, ram_sz, VMI_PM_UNKNOWN, VMI_OS_UNKNOWN);
    g_free(vmi->os_interface);
    vmi->os_interface = NULL;
    vmi->driver.get_vcpureg_ptr = mock_get_vcpureg_fail;
    vmi->max_physical_address = ram_sz;

    /* 1. PAE 32-bit fallback via VMI_PM_UNKNOWN */
    map_pae_4kb(ram, 0x2000, 0x3000, 0x4000, 0xc0001000ULL, 0x1000);
    map_pae_4kb(ram, 0x2000, 0x3000, 0x4000, 0xc0005000ULL, 0x5000);
    mock_write_u32(ram, 0x5000 + 0x10, 0xc0005010U);
    mock_write_u32(ram, 0x5000 + 0x20, 0);
    mock_write_u32(ram, 0x5000 + 0x30, 0);
    memcpy(ram + 0x5000 + 0x40, "swapper", 8);

    const char *sysmap_pae =
        "00001000 A phys_startup_32\n"
        "c0001000 T startup_32\n"
        "c0002000 D swapper_pg_dir\n"
        "c0005000 D init_task\n";
    char *pae_path = write_temp_fixture(".pmap", sysmap_pae, strlen(sysmap_pae));
    uint64_t o_tasks = 0x10, o_mm = 0x20, o_pid = 0x30, o_name = 0x40;
    GHashTable *cfg = g_hash_table_new(g_str_hash, g_str_equal);
    g_hash_table_insert(cfg, "sysmap", pae_path);
    g_hash_table_insert(cfg, "linux_tasks", &o_tasks);
    g_hash_table_insert(cfg, "linux_mm", &o_mm);
    g_hash_table_insert(cfg, "linux_pid", &o_pid);
    g_hash_table_insert(cfg, "linux_name", &o_name);
    status_t rc_pae = linux_init(vmi, cfg);
    (void)rc_pae;
    /* Continue to 64-bit cases */

    if (vmi->os_interface && vmi->os_interface->os_teardown)
        vmi->os_interface->os_teardown(vmi);
    g_free(vmi->os_interface);
    vmi->os_interface = NULL;

    /* 2. 64-bit init_level4_pgt path */
    memset(ram, 0, ram_sz);
    map_ia32e_4kb(ram, 0x2000, 0x3000, 0x4000, 0x5000, 0xffffffff81000000ULL, 0x1000000ULL - 0x1000000ULL + 0x1000);
    /* boundary = virt_start - phys_start = 0xffffffff81000000 - 0x1000 = 0xffffffff80fff000 */
    /* Simpler: phys_startup_64 = 0x1000, startup_64 = 0xffffffff80001000 -> boundary = 0xffffffff80000000 */
    /* init_level4_pgt = 0xffffffff80002000 -> PA 0x2000 */
    memset(ram, 0, ram_sz);
    map_ia32e_4kb(ram, 0x2000, 0x3000, 0x4000, 0x5000, 0xffffffff80001000ULL, 0x1000);
    map_ia32e_4kb(ram, 0x2000, 0x3000, 0x4000, 0x5000, 0xffffffff80006000ULL, 0x6000);
    mock_write_u64(ram, 0x6000 + 0x10, 0xffffffff80006010ULL);
    mock_write_u64(ram, 0x6000 + 0x20, 0);
    mock_write_u32(ram, 0x6000 + 0x30, 0);
    memcpy(ram + 0x6000 + 0x40, "swapper", 8);

    const char *sysmap64 =
        "0000000000001000 A phys_startup_64\n"
        "ffffffff80001000 T startup_64\n"
        "ffffffff80002000 D init_level4_pgt\n"
        "ffffffff80006000 D init_task\n";
    char *m64_path = write_temp_fixture(".m64", sysmap64, strlen(sysmap64));
    g_hash_table_insert(cfg, "sysmap", m64_path);
    vmi->kpgd = 0;
    vmi->init_task = 0;
    vmi->page_mode = VMI_PM_IA32E;
    ck_assert_int_eq(linux_init(vmi, cfg), VMI_SUCCESS);
    ck_assert_uint_eq(vmi->kpgd, 0x2000);

    if (vmi->os_interface && vmi->os_interface->os_teardown)
        vmi->os_interface->os_teardown(vmi);
    g_free(vmi->os_interface);
    vmi->os_interface = NULL;

    /* 2b. Empty RAM with swapper_pg_dir forces LEGACY -> PAE -> AARCH32 fallthrough */
    memset(ram, 0, ram_sz);
    g_hash_table_insert(cfg, "sysmap", pae_path);
    vmi->kpgd = 0;
    vmi->init_task = 0;
    vmi->page_mode = VMI_PM_UNKNOWN;
    ck_assert_int_eq(linux_init(vmi, cfg), VMI_FAILURE);

    /* 3. init_top_pgt without boundary returns VMI_FAILURE */
    const char *sysmap_top =
        "ffffffff80002000 D init_top_pgt\n"
        "ffffffff80006000 D init_task\n";
    char *top_path = write_temp_fixture(".top", sysmap_top, strlen(sysmap_top));
    g_hash_table_insert(cfg, "sysmap", top_path);
    vmi->kpgd = 0;
    vmi->init_task = 0;
    vmi->page_mode = VMI_PM_UNKNOWN;
    ck_assert_int_eq(linux_init(vmi, cfg), VMI_FAILURE);

    g_hash_table_destroy(cfg);
    free_mock_vmi(vmi);
    g_free(ram);
    unlink(top_path);
    g_free(top_path);
    unlink(m64_path);
    g_free(m64_path);
    unlink(pae_path);
    g_free(pae_path);
}
END_TEST

TCase *linux_offline_tcase(void)
{
    TCase *tc = tcase_create("LibVMI Linux Offline");
    tcase_add_test(tc, test_linux_elfparse_gnu_and_sysv);
    tcase_add_test(tc, test_linux_system_map_addr_to_sym);
    tcase_add_test(tc, test_linux_config_ghashtable_all);
    tcase_add_test(tc, test_linux_init_and_kaslr);
    tcase_add_test(tc, test_linux_filemode_init);
    tcase_add_test(tc, test_linux_filemode_init_64bit_and_pae);
    return tc;
}
