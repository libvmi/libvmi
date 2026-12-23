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

#include <config.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <libvmi/libvmi.h>
#include <libvmi/driver/memory_cache.h>
#include <libvmi/arch/arch_interface.h>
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

static void *mock_mmap_guest(vmi_instance_t vmi, unsigned long *pfns, unsigned int count, int prot)
{
    (void)vmi;
    (void)pfns;
    (void)prot;
    if (count == 0)
        return NULL;
    return g_malloc0((size_t)count * VMI_PS_4KB);
}

static status_t mock_get_vcpureg_fail(vmi_instance_t vmi, uint64_t *value, reg_t reg, unsigned long vcpu)
{
    (void)vmi;
    (void)value;
    (void)reg;
    (void)vcpu;
    return VMI_FAILURE;
}

START_TEST(test_mmap_guest_safety_and_tm)
{
    uint8_t *ram = g_malloc0(RAM_SIZE);
    map_ia32e_4kb(ram, PML4_PA, PDPT_PA, PD_PA, PT_PA, TEST_VA, DATA_PA1);
    map_ia32e_4kb(ram, PML4_PA, PDPT_PA, PD_PA, PT_PA, TEST_VA + 0x1000, DATA_PA2);
    vmi_instance_t vmi = make_mock_vmi(ram, RAM_SIZE, VMI_PM_IA32E, VMI_OS_LINUX);
    vmi->kpgd = PML4_PA;
    vmi->driver.mmap_guest = mock_mmap_guest;
    sym_cache_set(vmi, 0, 0, "mm_sym", TEST_VA);

    void *ptrs[2] = { NULL, NULL };
    ACCESS_CONTEXT(ctx_none, .translate_mechanism = VMI_TM_NONE, .addr = DATA_PA1);
    ck_assert_int_eq(vmi_mmap_guest(vmi, &ctx_none, 2, PROT_READ, ptrs), VMI_FAILURE);

    ACCESS_CONTEXT(ctx_dtb, .translate_mechanism = VMI_TM_PROCESS_DTB, .pt = PML4_PA, .pm = VMI_PM_IA32E, .addr = TEST_VA);
    ck_assert_int_eq(vmi_mmap_guest(vmi, &ctx_dtb, 2, PROT_READ, ptrs), VMI_SUCCESS);
    g_free(ptrs[0]);

    ptrs[0] = NULL;
    ACCESS_CONTEXT(ctx_sym, .translate_mechanism = VMI_TM_KERNEL_SYMBOL, .ksym = "mm_sym");
    ck_assert_int_eq(vmi_mmap_guest(vmi, &ctx_sym, 1, PROT_READ, ptrs), VMI_SUCCESS);
    g_free(ptrs[0]);

    ptrs[0] = NULL;
    ACCESS_CONTEXT(ctx_pid0, .translate_mechanism = VMI_TM_PROCESS_PID, .pid = 0, .addr = TEST_VA);
    ck_assert_int_eq(vmi_mmap_guest(vmi, &ctx_pid0, 1, PROT_READ, ptrs), VMI_SUCCESS);
    g_free(ptrs[0]);

    free_mock_vmi(vmi);
    g_free(ram);
}
END_TEST

START_TEST(test_mmap_guest_error_paths)
{
    uint8_t *ram = g_malloc0(RAM_SIZE);
    vmi_instance_t vmi = make_mock_vmi(ram, RAM_SIZE, VMI_PM_IA32E, VMI_OS_LINUX);
    vmi->kpgd = PML4_PA;
    void *ptr = NULL;
    ACCESS_CONTEXT(ctx, .translate_mechanism = VMI_TM_NONE, .addr = DATA_PA1);

    ck_assert_int_eq(vmi_mmap_guest(vmi, &ctx, 1, PROT_READ, &ptr), VMI_FAILURE);
    vmi->driver.mmap_guest = mock_mmap_guest;
    ck_assert_int_eq(vmi_mmap_guest(vmi, &ctx, 0, PROT_READ, &ptr), VMI_FAILURE);
    ck_assert_int_eq(vmi_mmap_guest(vmi, &ctx, 1, PROT_READ, NULL), VMI_FAILURE);
    ck_assert_int_eq(vmi_mmap_guest(NULL, &ctx, 1, PROT_READ, &ptr), VMI_FAILURE);

    ACCESS_CONTEXT(bad_tm, .translate_mechanism = 99, .addr = DATA_PA1);
    ck_assert_int_eq(vmi_mmap_guest(vmi, &bad_tm, 1, PROT_READ, &ptr), VMI_FAILURE);

    ACCESS_CONTEXT(bad_pid, .translate_mechanism = VMI_TM_PROCESS_PID, .pid = 55, .addr = TEST_VA);
    ck_assert_int_eq(vmi_mmap_guest(vmi, &bad_pid, 1, PROT_READ, &ptr), VMI_FAILURE);

    ACCESS_CONTEXT(bad_sym, .translate_mechanism = VMI_TM_KERNEL_SYMBOL, .ksym = "missing");
    ck_assert_int_eq(vmi_mmap_guest(vmi, &bad_sym, 1, PROT_READ, &ptr), VMI_FAILURE);

    ACCESS_CONTEXT(bad_npt, .translate_mechanism = VMI_TM_NONE, .addr = DATA_PA1, .npt = 0x1000, .npm = VMI_PM_NONE);
    ck_assert_int_eq(vmi_mmap_guest(vmi, &bad_npt, 1, PROT_READ, &ptr), VMI_FAILURE);

    ACCESS_CONTEXT(unmapped, .translate_mechanism = VMI_TM_PROCESS_DTB, .pt = PML4_PA, .pm = VMI_PM_IA32E, .addr = 0x900000ULL);
    ptr = (void *)0x1;
    ck_assert_int_eq(vmi_mmap_guest(vmi, &unmapped, 1, PROT_READ, &ptr), VMI_SUCCESS);
    ck_assert_ptr_null(ptr);

    free_mock_vmi(vmi);
    g_free(ram);
}
END_TEST

START_TEST(test_memory_cache_create_new_entry)
{
    uint8_t *ram = g_malloc0(RAM_SIZE);
    vmi_instance_t vmi = make_mock_vmi(ram, RAM_SIZE, VMI_PM_IA32E, VMI_OS_LINUX);
    vmi->vm_type = HVM;

    void *p = memory_cache_insert(vmi, 0x1000);
    ck_assert_ptr_nonnull(p);
    void *p2 = memory_cache_insert(vmi, 0x1000);
    ck_assert_ptr_eq(p, p2);
    ck_assert_ptr_null(memory_cache_insert(vmi, RAM_SIZE + 0x1000));

    vmi->vm_type = NORMAL;
    ck_assert_ptr_null(memory_cache_insert(vmi, RAM_SIZE + 0x1000));

    vmi->vm_type = PV32;
    ck_assert_ptr_null(memory_cache_insert(vmi, RAM_SIZE + 0x1000));

    /* With memory_map_t: inside and outside range */
    memory_map_t *mm = g_malloc0(sizeof(memory_map_t) + sizeof(uint64_t[2]));
    mm->count = 1;
    mm->range[0][0] = 0x1000;
    mm->range[0][1] = 0x5000;
    vmi->vm_type = HVM;
    vmi->memmap = mm;
    ck_assert_ptr_nonnull(memory_cache_insert(vmi, 0x2000));
    ck_assert_ptr_null(memory_cache_insert(vmi, 0x8000));
    vmi->memmap = NULL;
    g_free(mm);

    free_mock_vmi(vmi);
    g_free(ram);
}
END_TEST

static uint64_t g_cr0, g_cr3, g_cr4, g_efer;
static status_t mock_x86_get_vcpureg(vmi_instance_t vmi, uint64_t *value, reg_t reg, unsigned long vcpu)
{
    (void)vmi;
    (void)vcpu;
    switch (reg) {
        case CR0:
            *value = g_cr0;
            return VMI_SUCCESS;
        case CR3:
            *value = g_cr3;
            return VMI_SUCCESS;
        case CR4:
            *value = g_cr4;
            return VMI_SUCCESS;
        case MSR_EFER:
            *value = g_efer;
            return VMI_SUCCESS;
        default:
            return VMI_FAILURE;
    }
}

START_TEST(test_page_mode_x86_variants)
{
    uint8_t *ram = g_malloc0(RAM_SIZE);
    vmi_instance_t vmi = make_mock_vmi(ram, RAM_SIZE, VMI_PM_UNKNOWN, VMI_OS_LINUX);
    page_mode_t pm = VMI_PM_UNKNOWN;
    vmi->driver.get_vcpureg_ptr = mock_x86_get_vcpureg;

    g_cr0 = VMI_BIT_MASK(31, 31);
    g_cr4 = VMI_BIT_MASK(5, 5) | VMI_BIT_MASK(4, 4);
    g_efer = VMI_BIT_MASK(8, 8);
    g_cr3 = 0x1000;
    ck_assert_int_eq(get_vcpu_page_mode(vmi, 0, &pm), VMI_SUCCESS);
    ck_assert_int_eq(pm, VMI_PM_IA32E);

    g_efer = 0;
    vmi->page_mode = VMI_PM_UNKNOWN;
    ck_assert_int_eq(get_vcpu_page_mode(vmi, 0, &pm), VMI_SUCCESS);
    ck_assert_int_eq(pm, VMI_PM_PAE);

    g_cr4 = 0;
    vmi->page_mode = VMI_PM_UNKNOWN;
    ck_assert_int_eq(get_vcpu_page_mode(vmi, 0, &pm), VMI_SUCCESS);
    ck_assert_int_eq(pm, VMI_PM_LEGACY);

    g_cr0 = 0;
    vmi->page_mode = VMI_PM_UNKNOWN;
    ck_assert_int_eq(get_vcpu_page_mode(vmi, 0, &pm), VMI_SUCCESS);
    ck_assert_int_eq(pm, VMI_PM_NONE);

    vmi->driver.get_vcpureg_ptr = mock_get_vcpureg_fail;
    ck_assert_int_eq(get_vcpu_page_mode(vmi, 0, &pm), VMI_FAILURE);

    free_mock_vmi(vmi);
    g_free(ram);
}
END_TEST

static uint64_t g_cpsr, g_tcr_el1;
static status_t mock_arm_get_vcpureg(vmi_instance_t vmi, uint64_t *value, reg_t reg, unsigned long vcpu)
{
    (void)vmi;
    (void)vcpu;
    switch (reg) {
        case CPSR:
            *value = g_cpsr;
            return VMI_SUCCESS;
        case TCR_EL1:
            *value = g_tcr_el1;
            return VMI_SUCCESS;
        default:
            return VMI_FAILURE;
    }
}

START_TEST(test_page_mode_arm_variants)
{
    uint8_t *ram = g_malloc0(RAM_SIZE);
    vmi_instance_t vmi = make_mock_vmi(ram, RAM_SIZE, VMI_PM_UNKNOWN, VMI_OS_LINUX);
    vmi->vm_type = NORMAL;
    page_mode_t pm = VMI_PM_UNKNOWN;
    vmi->driver.get_vcpureg_ptr = mock_arm_get_vcpureg;

    g_cpsr = 0x10U;
    ck_assert_int_eq(get_vcpu_page_mode(vmi, 0, &pm), VMI_SUCCESS);
    ck_assert_int_eq(pm, VMI_PM_AARCH32);

    g_cpsr = 0;
    g_tcr_el1 = (2ULL << 30) | (0ULL << 14) | (16ULL << 16) | 16ULL;
    ck_assert_int_eq(get_vcpu_page_mode(vmi, 0, &pm), VMI_SUCCESS);
    ck_assert_int_eq(pm, VMI_PM_AARCH64);

    g_tcr_el1 = (3ULL << 30) | (1ULL << 14) | (22ULL << 16) | 22ULL;
    ck_assert_int_eq(get_vcpu_page_mode(vmi, 0, &pm), VMI_SUCCESS);
    ck_assert_int_eq(pm, VMI_PM_AARCH64);

    vmi->driver.get_vcpureg_ptr = mock_get_vcpureg_fail;
    (void)get_vcpu_page_mode(vmi, 0, &pm);

    free_mock_vmi(vmi);
    g_free(ram);
}
END_TEST


#include <endian.h>
#include <string.h>
#include <unistd.h>
#include <libvmi/disk/vbd_private.h>
extern status_t vbd_read_qcow2_disk(vmi_instance_t vmi, const char *backend_path, uint64_t offset, uint64_t count, void *buffer);

static char *write_qcow2_fixture(const char *backing_str, uint64_t l1_entry, uint64_t l2_entry, const uint8_t *cluster_data, size_t cluster_size)
{
    /* Layout: [0..0x200) header + backing string, [0x200..0x400) L1, [0x1000..0x2000) L2, [0x2000..0x3000) data cluster */
    size_t total = 0x2000 + cluster_size;
    uint8_t *buf = g_malloc0(total);
    QCowHeader hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = htobe32(QCOW2_MAGIC);
    hdr.version = htobe32(3);
    if (backing_str) {
        size_t blen = strlen(backing_str);
        hdr.backing_file_offset = htobe64(0x80);
        hdr.backing_file_size = htobe32((uint32_t)blen);
        memcpy(buf + 0x80, backing_str, blen);
    }
    hdr.cluster_bits = htobe32(12); /* 4096-byte clusters */
    hdr.size = htobe64(cluster_size * 4);
    hdr.l1_size = htobe32(1);
    hdr.l1_table_offset = htobe64(0x200);
    memcpy(buf, &hdr, sizeof(hdr));

    uint64_t l1_be = htobe64(l1_entry);
    memcpy(buf + 0x200, &l1_be, sizeof(l1_be));
    uint64_t l2_be = htobe64(l2_entry);
    memcpy(buf + 0x1000, &l2_be, sizeof(l2_be));
    if (cluster_data) {
        memcpy(buf + 0x2000, cluster_data, cluster_size);
    }
    char *path = write_temp_fixture(".qcow2", (const char *)buf, total);
    g_free(buf);
    return path;
}

START_TEST(test_vbd_qcow2_synthetic)
{
    uint8_t data[4096];
    for (size_t i = 0; i < sizeof(data); i++)
        data[i] = (uint8_t)(i & 0xff);

    uint8_t out[4096];
    memset(out, 0, sizeof(out));

    /* Backing image with allocated standard cluster at offset 0x2000 */
    char *backing = write_qcow2_fixture(NULL, 0x1000ULL, 0x2000ULL, data, sizeof(data));
    ck_assert_ptr_nonnull(backing);
    ck_assert_int_eq(vbd_read_qcow2_disk(NULL, backing, 0, 16, out), VMI_SUCCESS);
    ck_assert_int_eq(memcmp(out, data, 16), 0);

    /* Unallocated L2 entry (offset 0) with absolute backing file path */
    char *overlay_abs = write_qcow2_fixture(backing, 0, 0, NULL, sizeof(data));
    memset(out, 0, sizeof(out));
    ck_assert_int_eq(vbd_read_qcow2_disk(NULL, overlay_abs, 0, 16, out), VMI_SUCCESS);
    ck_assert_int_eq(memcmp(out, data, 16), 0);

    /* Allocated L2 table, unallocated cluster (0) with json: backing path */
    char json_back[1024];
    snprintf(json_back, sizeof(json_back), "json:{\"driver\": \"qcow2\", \"filename\": \"%s\"}", backing);
    char *overlay_json = write_qcow2_fixture(json_back, 0x1000ULL, 0, NULL, sizeof(data));
    memset(out, 0, sizeof(out));
    ck_assert_int_eq(vbd_read_qcow2_disk(NULL, overlay_json, 0, 16, out), VMI_SUCCESS);

    /* Relative backing file path (exercises Bug #11 fix) */
    const char *base = strrchr(backing, '/');
    base = base ? base + 1 : backing;
    char *overlay_rel = write_qcow2_fixture(base, 0, 0, NULL, sizeof(data));
    memset(out, 0, sizeof(out));
    ck_assert_int_eq(vbd_read_qcow2_disk(NULL, overlay_rel, 0, 16, out), VMI_SUCCESS);
    ck_assert_int_eq(memcmp(out, data, 16), 0);

    /* Error paths: nonexistent file, bad magic, unallocated with no backing, L1 OOB */
    ck_assert_int_eq(vbd_read_qcow2_disk(NULL, "/tmp/nonexistent_libvmi_qcow2", 0, 16, out), VMI_FAILURE);
    char *bad = write_temp_fixture(".bad", "not_a_qcow2", 11);
    ck_assert_int_eq(vbd_read_qcow2_disk(NULL, bad, 0, 16, out), VMI_FAILURE);
    char *noback = write_qcow2_fixture(NULL, 0, 0, NULL, sizeof(data));
    ck_assert_int_eq(vbd_read_qcow2_disk(NULL, noback, 0, 16, out), VMI_FAILURE);
    char *noback_c = write_qcow2_fixture(NULL, 0x1000ULL, 0, NULL, sizeof(data));
    ck_assert_int_eq(vbd_read_qcow2_disk(NULL, noback_c, 0, 16, out), VMI_FAILURE);
    ck_assert_int_eq(vbd_read_qcow2_disk(NULL, backing, 0x40000000ULL, 16, out), VMI_FAILURE);

    /* Unallocated compressed entry with bad size triggers compressed branch */
    char *bad_comp = write_qcow2_fixture(NULL, 0x1000ULL, QCOW2_L2_ENTRY_CLUSTER_TYPE_FLAG | 0x2000ULL, data, sizeof(data));
    ck_assert_int_eq(vbd_read_qcow2_disk(NULL, bad_comp, 0, 16, out), VMI_FAILURE);

    unlink(bad_comp);
    g_free(bad_comp);
    unlink(noback_c);
    g_free(noback_c);
    unlink(noback);
    g_free(noback);
    unlink(bad);
    g_free(bad);
    unlink(overlay_rel);
    g_free(overlay_rel);
    unlink(overlay_json);
    g_free(overlay_json);
    unlink(overlay_abs);
    g_free(overlay_abs);
    unlink(backing);
    g_free(backing);
}
END_TEST

extern GHashTable *init_config(vmi_instance_t vmi, vmi_config_t config_mode, void *config, vmi_init_error_t *error);

START_TEST(test_core_init_and_config)
{
    uint8_t *dump = g_malloc0(64 * 1024);
    char *dump_path = write_temp_fixture(".raw", (const char *)dump, 64 * 1024);
    g_free(dump);

    vmi_init_error_t err = VMI_INIT_ERROR_NONE;
    vmi_instance_t vmi = NULL;

    /* NULL vmi / bad domain args */
    ck_assert_int_eq(vmi_init(NULL, VMI_FILE, dump_path, 0, NULL, &err), VMI_FAILURE);
    ck_assert_int_eq(vmi_init(&vmi, VMI_FILE, NULL, 0, NULL, &err), VMI_FAILURE);
    ck_assert_int_eq(err, VMI_INIT_ERROR_VM_NOT_FOUND);

    /* Successful file-mode vmi_init */
    ck_assert_int_eq(vmi_init(&vmi, VMI_FILE, dump_path, VMI_INIT_DOMAINNAME, NULL, &err), VMI_SUCCESS);
    ck_assert_ptr_nonnull(vmi);

    /* init_config error paths */
    ck_assert_ptr_null(init_config(vmi, VMI_CONFIG_GHASHTABLE, NULL, &err));
    ck_assert_int_eq(err, VMI_INIT_ERROR_NO_CONFIG);
    ck_assert_ptr_null(init_config(vmi, (vmi_config_t)99, NULL, &err));

#ifdef ENABLE_JSON_PROFILES
    ck_assert_ptr_null(init_config(vmi, VMI_CONFIG_JSON_PATH, NULL, &err));
    ck_assert_int_eq(err, VMI_INIT_ERROR_NO_CONFIG);
#endif

    /* init_config with VMI_CONFIG_GHASHTABLE missing os_type */
    GHashTable *ht = g_hash_table_new(g_str_hash, g_str_equal);
    ck_assert_ptr_null(init_config(vmi, VMI_CONFIG_GHASHTABLE, ht, &err));
    ck_assert_int_eq(err, VMI_INIT_ERROR_NO_CONFIG_ENTRY);

    /* init_config with VMI_CONFIG_STRING */
    const char *cfg = "{ ostype = \"Linux\"; }";
    GHashTable *parsed = init_config(vmi, VMI_CONFIG_STRING, (void *)cfg, &err);
    ck_assert_ptr_nonnull(parsed);
    ck_assert_int_eq(vmi->os_type, VMI_OS_LINUX);
    g_hash_table_destroy(parsed);

    /* init_config with VMI_CONFIG_FILE_PATH */
    const char *fcfg = "testvm { ostype = \"Windows\"; }";
    char *cfg_path = write_temp_fixture(".conf", fcfg, strlen(fcfg));
    ck_assert_ptr_null(init_config(vmi, VMI_CONFIG_FILE_PATH, "/tmp/nonexistent_libvmi_cfg", &err));
    unlink(cfg_path);
    g_free(cfg_path);

    /* vmi_init_os with NULL vmi and invalid config */
    ck_assert_int_eq(vmi_init_os(NULL, VMI_CONFIG_GHASHTABLE, ht, &err), VMI_OS_UNKNOWN);
    ck_assert_int_eq(vmi_init_os(vmi, VMI_CONFIG_GHASHTABLE, ht, &err), VMI_OS_UNKNOWN);

    /* vmi_init_os with Linux os_type (fails linux_init on zeroed dump, exercises dispatch) */
    g_hash_table_insert(ht, "ostype", "Linux");
    ck_assert_int_eq(vmi_init_os(vmi, VMI_CONFIG_GHASHTABLE, ht, &err), VMI_OS_UNKNOWN);
    ck_assert_int_eq(err, VMI_INIT_ERROR_OS);

    /* vmi_init_os with Windows os_type (exercises windows_init dispatch) */
    g_hash_table_insert(ht, "ostype", "Windows");
    ck_assert_int_eq(vmi_init_os(vmi, VMI_CONFIG_GHASHTABLE, ht, &err), VMI_OS_UNKNOWN);

    g_hash_table_destroy(ht);
    vmi_destroy(vmi);

    /* VMI_INIT_DOMAINID rejected for file mode */
    uint64_t bad_id = 123;
    vmi = NULL;
    ck_assert_int_eq(vmi_init(&vmi, VMI_FILE, &bad_id, VMI_INIT_DOMAINID, NULL, &err), VMI_FAILURE);

    unlink(dump_path);
    g_free(dump_path);
}
END_TEST


START_TEST(test_core_set_id_and_init_os_gaps)
{
    uint8_t *ram = g_malloc0(64 * 1024);
    vmi_instance_t vmi = make_mock_vmi(ram, 64 * 1024, VMI_PM_IA32E, VMI_OS_UNKNOWN);
    /* vmi_init_os: FreeBSD, OSX, and non-FILE paging-fail paths */
    vmi_init_error_t err = VMI_INIT_ERROR_NONE;
    GHashTable *ht = g_hash_table_new(g_str_hash, g_str_equal);
    vmi->mode = VMI_FILE;
#ifdef ENABLE_FREEBSD
    g_hash_table_insert(ht, "ostype", "FreeBSD");
    ck_assert_int_eq(vmi_init_os(vmi, VMI_CONFIG_GHASHTABLE, ht, &err), VMI_OS_UNKNOWN);
#endif
#ifdef ENABLE_OSX
    g_hash_table_insert(ht, "ostype", "OSX");
    ck_assert_int_eq(vmi_init_os(vmi, VMI_CONFIG_GHASHTABLE, ht, &err), VMI_OS_UNKNOWN);
#endif
    vmi->mode = VMI_XEN;
    vmi->page_mode = VMI_PM_UNKNOWN;
    g_hash_table_insert(ht, "ostype", "Linux");
    ck_assert_int_eq(vmi_init_os(vmi, VMI_CONFIG_GHASHTABLE, ht, &err), VMI_OS_UNKNOWN);
    ck_assert_int_eq(err, VMI_INIT_ERROR_OS);
    vmi->page_mode = VMI_PM_UNKNOWN;
    vmi->driver.get_vcpureg_ptr = mock_get_vcpureg_fail;
    ck_assert_int_eq(vmi_init_os(vmi, VMI_CONFIG_GHASHTABLE, ht, &err), VMI_OS_UNKNOWN);
    ck_assert_int_eq(err, VMI_INIT_ERROR_PAGING);
    g_hash_table_destroy(ht);

    /* vmi_init: invalid mode, VMI_INIT_EVENTS on file dump, and VMI_INIT_DATA_MEMMAP */
    vmi_instance_t v2 = NULL;
    uint8_t *dump = g_malloc0(64 * 1024);
    char *dump_path = write_temp_fixture(".raw", (const char *)dump, 64 * 1024);
    g_free(dump);

    ck_assert_int_eq(vmi_init(&v2, (vmi_mode_t)99, dump_path, VMI_INIT_DOMAINNAME, NULL, &err), VMI_FAILURE);
    ck_assert_int_eq(vmi_init(&v2, VMI_FILE, dump_path, VMI_INIT_DOMAINNAME | VMI_INIT_EVENTS, NULL, &err), VMI_FAILURE);
    ck_assert_int_eq(err, VMI_INIT_ERROR_EVENTS);

    /* VMI_INIT_DATA_MEMMAP */
    memory_map_t *mm = g_malloc0(sizeof(*mm) + sizeof(addr_t) * 2);
    mm->count = 1;
    mm->range[0][0] = 0;
    mm->range[0][1] = 64 * 1024;
    vmi_init_data_t *idata = g_malloc0(sizeof(*idata) + sizeof(idata->entry[0]));
    idata->count = 1;
    idata->entry[0].type = VMI_INIT_DATA_MEMMAP;
    idata->entry[0].data = mm;
    ck_assert_int_eq(vmi_init(&v2, VMI_FILE, dump_path, VMI_INIT_DOMAINNAME, idata, &err), VMI_SUCCESS);
    vmi_destroy(v2);
    g_free(mm);
    g_free(idata);

    unlink(dump_path);
    g_free(dump_path);
    free_mock_vmi(vmi);
    g_free(ram);
}
END_TEST

TCase *core_extra_tcase(void)
{
    TCase *tc = tcase_create("LibVMI Core Extra");
    tcase_add_test(tc, test_mmap_guest_safety_and_tm);
    tcase_add_test(tc, test_mmap_guest_error_paths);
    tcase_add_test(tc, test_memory_cache_create_new_entry);
    tcase_add_test(tc, test_page_mode_x86_variants);
    tcase_add_test(tc, test_page_mode_arm_variants);
    tcase_add_test(tc, test_vbd_qcow2_synthetic);
    tcase_add_test(tc, test_core_init_and_config);
    tcase_add_test(tc, test_core_set_id_and_init_os_gaps);
    return tc;
}
