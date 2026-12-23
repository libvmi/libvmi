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

#include "test_helpers.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>
#include <libvmi/cache.h>
#include <libvmi/driver/memory_cache.h>
#include <libvmi/events.h>
#include <libvmi/arch/arch_interface.h>

static void *mock_read_page(vmi_instance_t vmi, addr_t pfn)
{
    mock_vmi_state_t *st = (mock_vmi_state_t *)vmi->driver.driver_data;
    addr_t pa = pfn << vmi->page_shift;
    if (!st || !st->ram || pa >= st->ram_size)
        return NULL;
    return st->ram + pa;
}

static status_t mock_write(vmi_instance_t vmi, addr_t paddr, void *buf, uint32_t length)
{
    mock_vmi_state_t *st = (mock_vmi_state_t *)vmi->driver.driver_data;
    if (!st || !st->ram)
        return VMI_FAILURE;
    st->write_count++;
    if (st->next_write_rc != VMI_SUCCESS)
        return st->next_write_rc;
    if (paddr >= st->ram_size || length > st->ram_size - paddr)
        return VMI_FAILURE;
    memcpy(st->ram + paddr, buf, length);
    return VMI_SUCCESS;
}

static status_t mock_get_memsize(vmi_instance_t vmi, uint64_t *allocated_ram_size, addr_t *maximum_physical_address)
{
    mock_vmi_state_t *st = (mock_vmi_state_t *)vmi->driver.driver_data;
    if (!st)
        return VMI_FAILURE;
    if (allocated_ram_size)
        *allocated_ram_size = st->ram_size;
    if (maximum_physical_address)
        *maximum_physical_address = st->ram_size;
    return VMI_SUCCESS;
}

static status_t mock_get_vcpureg(vmi_instance_t vmi, uint64_t *value, reg_t reg, unsigned long vcpu)
{
    (void)vcpu;
    mock_vmi_state_t *st = (mock_vmi_state_t *)vmi->driver.driver_data;
    if (!st || !value)
        return VMI_FAILURE;
    *value = st->regs[reg % 64];
    return VMI_SUCCESS;
}

static status_t mock_set_vcpureg(vmi_instance_t vmi, uint64_t value, reg_t reg, unsigned long vcpu)
{
    (void)vcpu;
    mock_vmi_state_t *st = (mock_vmi_state_t *)vmi->driver.driver_data;
    if (!st)
        return VMI_FAILURE;
    st->regs[reg % 64] = value;
    return VMI_SUCCESS;
}

static status_t mock_set_reg_access(vmi_instance_t vmi, reg_event_t *event)
{
    (void)event;
    mock_vmi_state_t *st = (mock_vmi_state_t *)vmi->driver.driver_data;
    st->set_reg_access_calls++;
    return st->next_reg_access_rc;
}

static status_t mock_set_mem_access(vmi_instance_t vmi, addr_t gpfn, vmi_mem_access_t page_access_flag, uint16_t view)
{
    (void)gpfn;
    (void)page_access_flag;
    (void)view;
    mock_vmi_state_t *st = (mock_vmi_state_t *)vmi->driver.driver_data;
    st->set_mem_access_calls++;
    return st->next_mem_access_rc;
}

static status_t mock_set_intr_access(vmi_instance_t vmi, interrupt_event_t *event, bool enabled)
{
    (void)event;
    (void)enabled;
    mock_vmi_state_t *st = (mock_vmi_state_t *)vmi->driver.driver_data;
    st->set_intr_access_calls++;
    return VMI_SUCCESS;
}

static status_t mock_start_ss(vmi_instance_t vmi, single_step_event_t *event)
{
    (void)event;
    mock_vmi_state_t *st = (mock_vmi_state_t *)vmi->driver.driver_data;
    st->start_ss_calls++;
    return st->next_start_ss_rc;
}

static status_t mock_stop_ss(vmi_instance_t vmi, uint32_t vcpu)
{
    (void)vcpu;
    mock_vmi_state_t *st = (mock_vmi_state_t *)vmi->driver.driver_data;
    st->stop_ss_calls++;
    return VMI_SUCCESS;
}

static void *mock_get_data(vmi_instance_t vmi, addr_t paddr, uint32_t pid)
{
    (void)pid;
    mock_vmi_state_t *st = (mock_vmi_state_t *)vmi->driver.driver_data;
    addr_t page = paddr & ~((addr_t)vmi->page_size - 1);
    if (!st || !st->ram || page >= st->ram_size)
        return NULL;
    return st->ram + page;
}

static void mock_release_data(vmi_instance_t vmi, void *data, size_t size)
{
    (void)vmi;
    (void)data;
    (void)size;
}

static void mock_destroy(vmi_instance_t vmi)
{
    (void)vmi;
}

vmi_instance_t make_mock_vmi(uint8_t *ram, size_t ram_size, page_mode_t pm, os_t os)
{
    vmi_instance_t vmi = g_malloc0(sizeof(struct vmi_instance));
    mock_vmi_state_t *st = g_malloc0(sizeof(mock_vmi_state_t));
    st->ram = ram;
    st->ram_size = ram_size;
    st->next_write_rc = VMI_SUCCESS;
    st->next_reg_access_rc = VMI_SUCCESS;
    st->next_mem_access_rc = VMI_SUCCESS;
    st->next_start_ss_rc = VMI_SUCCESS;

    vmi->mode = VMI_XEN;
    vmi->os_type = os;
    vmi->page_mode = pm;
    vmi->page_size = VMI_PS_4KB;
    vmi->memory_cache_size_max = 64;
    vmi->page_shift = 12;
    vmi->allocated_ram_size = ram_size;
    vmi->max_physical_address = ram_size;
    vmi->num_vcpus = 2;
    vmi->init_flags = VMI_INIT_EVENTS;

    vmi->driver.initialized = true;
    vmi->driver.driver_data = st;
    vmi->driver.read_page_ptr = mock_read_page;
    vmi->driver.write_ptr = mock_write;
    vmi->driver.get_memsize_ptr = mock_get_memsize;
    vmi->driver.get_vcpureg_ptr = mock_get_vcpureg;
    vmi->driver.set_vcpureg_ptr = mock_set_vcpureg;
    vmi->driver.set_reg_access_ptr = mock_set_reg_access;
    vmi->driver.set_mem_access_ptr = mock_set_mem_access;
    vmi->driver.set_intr_access_ptr = mock_set_intr_access;
    vmi->driver.start_single_step_ptr = mock_start_ss;
    vmi->driver.stop_single_step_ptr = mock_stop_ss;
    vmi->driver.destroy_ptr = mock_destroy;
    vmi->os_interface = g_malloc0(sizeof(struct os_interface));

    vmi->get_data_callback = mock_get_data;
    vmi->release_data_callback = mock_release_data;

    vmi->pid_cache = NULL;
    vmi->sym_cache = NULL;
    vmi->rva_cache = NULL;
    vmi->v2p_cache = NULL;
    pid_cache_init(vmi);
    sym_cache_init(vmi);
    rva_cache_init(vmi);
    v2p_cache_init(vmi);
#ifdef ENABLE_PAGE_CACHE
    vmi->memory_cache = NULL;
    vmi->memory_cache_lru = NULL;
    memory_cache_init(vmi, mock_get_data, mock_release_data, 16);
#endif
    arch_init_lookup_tables(vmi);
    arch_init(vmi);
    events_init(vmi);
    return vmi;
}

void free_mock_vmi(vmi_instance_t vmi)
{
    if (!vmi)
        return;
    events_destroy(vmi);
    pid_cache_destroy(vmi);
    sym_cache_destroy(vmi);
    rva_cache_destroy(vmi);
    v2p_cache_destroy(vmi);
#ifdef ENABLE_PAGE_CACHE
    memory_cache_destroy(vmi);
#endif
    g_free(vmi->driver.driver_data);
    g_free(vmi->image_type);
    g_free(vmi->os_interface);
    g_free(vmi->os_data);
    g_free(vmi);
}

mock_vmi_state_t *get_mock_state(vmi_instance_t vmi)
{
    return (mock_vmi_state_t *)vmi->driver.driver_data;
}

void mock_write_u32(uint8_t *ram, addr_t pa, uint32_t v)
{
    memcpy(ram + pa, &v, sizeof(v));
}

void mock_write_u64(uint8_t *ram, addr_t pa, uint64_t v)
{
    memcpy(ram + pa, &v, sizeof(v));
}

void map_ia32e_4kb(uint8_t *ram, addr_t pml4, addr_t pdpt, addr_t pd, addr_t pt, addr_t va, addr_t pa)
{
    uint64_t i4 = (va >> 39) & 0x1ff;
    uint64_t i3 = (va >> 30) & 0x1ff;
    uint64_t i2 = (va >> 21) & 0x1ff;
    uint64_t i1 = (va >> 12) & 0x1ff;
    mock_write_u64(ram, pml4 + i4 * 8, (pdpt & ~0xfffULL) | 0x3ULL);
    mock_write_u64(ram, pdpt + i3 * 8, (pd   & ~0xfffULL) | 0x3ULL);
    mock_write_u64(ram, pd   + i2 * 8, (pt   & ~0xfffULL) | 0x3ULL);
    mock_write_u64(ram, pt   + i1 * 8, (pa   & ~0xfffULL) | 0x3ULL);
}

void map_ia32e_2mb(uint8_t *ram, addr_t pml4, addr_t pdpt, addr_t pd, addr_t va, addr_t pa)
{
    uint64_t i4 = (va >> 39) & 0x1ff;
    uint64_t i3 = (va >> 30) & 0x1ff;
    uint64_t i2 = (va >> 21) & 0x1ff;
    mock_write_u64(ram, pml4 + i4 * 8, (pdpt & ~0xfffULL) | 0x3ULL);
    mock_write_u64(ram, pdpt + i3 * 8, (pd   & ~0xfffULL) | 0x3ULL);
    mock_write_u64(ram, pd   + i2 * 8, (pa   & ~0x1fffffULL) | 0x83ULL);
}

void map_ia32e_1gb(uint8_t *ram, addr_t pml4, addr_t pdpt, addr_t va, addr_t pa)
{
    uint64_t i4 = (va >> 39) & 0x1ff;
    uint64_t i3 = (va >> 30) & 0x1ff;
    mock_write_u64(ram, pml4 + i4 * 8, (pdpt & ~0xfffULL) | 0x3ULL);
    mock_write_u64(ram, pdpt + i3 * 8, (pa   & ~0x3fffffffULL) | 0x83ULL);
}

void map_pae_4kb(uint8_t *ram, addr_t pdpt, addr_t pd, addr_t pt, addr_t va, addr_t pa)
{
    uint64_t i3 = (va >> 30) & 0x3;
    uint64_t i2 = (va >> 21) & 0x1ff;
    uint64_t i1 = (va >> 12) & 0x1ff;
    mock_write_u64(ram, pdpt + i3 * 8, (pd & ~0xfffULL) | 0x1ULL);
    mock_write_u64(ram, pd   + i2 * 8, (pt & ~0xfffULL) | 0x3ULL);
    mock_write_u64(ram, pt   + i1 * 8, (pa & ~0xfffULL) | 0x3ULL);
}

void map_pae_2mb(uint8_t *ram, addr_t pdpt, addr_t pd, addr_t va, addr_t pa)
{
    uint64_t i3 = (va >> 30) & 0x3;
    uint64_t i2 = (va >> 21) & 0x1ff;
    mock_write_u64(ram, pdpt + i3 * 8, (pd & ~0xfffULL) | 0x1ULL);
    mock_write_u64(ram, pd   + i2 * 8, (pa & ~0x1fffffULL) | 0x83ULL);
}

void map_nopae_4kb(uint8_t *ram, addr_t pd, addr_t pt, addr_t va, addr_t pa)
{
    uint32_t i2 = (uint32_t)((va >> 22) & 0x3ff);
    uint32_t i1 = (uint32_t)((va >> 12) & 0x3ff);
    mock_write_u32(ram, pd + i2 * 4, ((uint32_t)pt & ~0xfffU) | 0x3U);
    mock_write_u32(ram, pt + i1 * 4, ((uint32_t)pa & ~0xfffU) | 0x3U);
}

void map_nopae_4mb(uint8_t *ram, addr_t pd, addr_t va, addr_t pa)
{
    uint32_t i2 = (uint32_t)((va >> 22) & 0x3ff);
    mock_write_u32(ram, pd + i2 * 4, ((uint32_t)pa & ~0x3fffffU) | 0x83U);
}

void map_aarch64_4kb_l3(uint8_t *ram, addr_t l0, addr_t l1, addr_t l2, addr_t l3, addr_t va, addr_t pa)
{
    uint64_t i0 = (va >> 39) & 0x1ff;
    uint64_t i1 = (va >> 30) & 0x1ff;
    uint64_t i2 = (va >> 21) & 0x1ff;
    uint64_t i3 = (va >> 12) & 0x1ff;
    mock_write_u64(ram, l0 + i0 * 8, (l1 & ~0xfffULL) | 0x3ULL);
    mock_write_u64(ram, l1 + i1 * 8, (l2 & ~0xfffULL) | 0x3ULL);
    mock_write_u64(ram, l2 + i2 * 8, (l3 & ~0xfffULL) | 0x3ULL);
    mock_write_u64(ram, l3 + i3 * 8, (pa & ~0xfffULL) | 0x3ULL);
}

void map_aarch64_4kb_block_l1(uint8_t *ram, addr_t l0, addr_t l1, addr_t va, addr_t pa)
{
    uint64_t i0 = (va >> 39) & 0x1ff;
    uint64_t i1 = (va >> 30) & 0x1ff;
    mock_write_u64(ram, l0 + i0 * 8, (l1 & ~0xfffULL) | 0x3ULL);
    mock_write_u64(ram, l1 + i1 * 8, (pa & ~0x3fffffffULL) | 0x1ULL);
}

void map_aarch64_4kb_block_l2(uint8_t *ram, addr_t l0, addr_t l1, addr_t l2, addr_t va, addr_t pa)
{
    uint64_t i0 = (va >> 39) & 0x1ff;
    uint64_t i1 = (va >> 30) & 0x1ff;
    uint64_t i2 = (va >> 21) & 0x1ff;
    mock_write_u64(ram, l0 + i0 * 8, (l1 & ~0xfffULL) | 0x3ULL);
    mock_write_u64(ram, l1 + i1 * 8, (l2 & ~0xfffULL) | 0x3ULL);
    mock_write_u64(ram, l2 + i2 * 8, (pa & ~0x1fffffULL) | 0x1ULL);
}

char *write_temp_fixture(const char *suffix, const char *content, size_t len)
{
    char tmpl[128];
    snprintf(tmpl, sizeof(tmpl), "/tmp/libvmi_test_XXXXXX%s", suffix ? suffix : "");
    int fd = mkstemps(tmpl, suffix ? (int)strlen(suffix) : 0);
    if (fd < 0)
        return NULL;
    size_t written = 0;
    while (written < len) {
        ssize_t n = write(fd, content + written, len - written);
        if (n <= 0) {
            close(fd);
            unlink(tmpl);
            return NULL;
        }
        written += (size_t)n;
    }
    close(fd);
    return g_strdup(tmpl);
}
