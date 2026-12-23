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

#ifndef LIBVMI_TEST_HELPERS_H
#define LIBVMI_TEST_HELPERS_H

#include <stddef.h>
#include <stdint.h>
#include <config.h>
#include <glib.h>
#include <libvmi/private.h>

typedef struct mock_vmi_state {
    uint8_t *ram;
    size_t ram_size;
    uint64_t regs[64];
    int write_count;
    int set_reg_access_calls;
    int set_mem_access_calls;
    int set_intr_access_calls;
    int start_ss_calls;
    int stop_ss_calls;
    status_t next_write_rc;
    status_t next_reg_access_rc;
    status_t next_mem_access_rc;
    status_t next_start_ss_rc;
} mock_vmi_state_t;

vmi_instance_t make_mock_vmi(uint8_t *ram, size_t ram_size, page_mode_t pm, os_t os);
void free_mock_vmi(vmi_instance_t vmi);
mock_vmi_state_t *get_mock_state(vmi_instance_t vmi);

/* Write raw LE values into mock RAM */
void mock_write_u32(uint8_t *ram, addr_t pa, uint32_t v);
void mock_write_u64(uint8_t *ram, addr_t pa, uint64_t v);

/* Synthetic page-table builders (caller provides zeroed ram buffer) */
void map_ia32e_4kb(uint8_t *ram, addr_t pml4, addr_t pdpt, addr_t pd, addr_t pt, addr_t va, addr_t pa);
void map_ia32e_2mb(uint8_t *ram, addr_t pml4, addr_t pdpt, addr_t pd, addr_t va, addr_t pa);
void map_ia32e_1gb(uint8_t *ram, addr_t pml4, addr_t pdpt, addr_t va, addr_t pa);

void map_pae_4kb(uint8_t *ram, addr_t pdpt, addr_t pd, addr_t pt, addr_t va, addr_t pa);
void map_pae_2mb(uint8_t *ram, addr_t pdpt, addr_t pd, addr_t va, addr_t pa);

void map_nopae_4kb(uint8_t *ram, addr_t pd, addr_t pt, addr_t va, addr_t pa);
void map_nopae_4mb(uint8_t *ram, addr_t pd, addr_t va, addr_t pa);

/* AArch64 4KB granule helpers */
void map_aarch64_4kb_l3(uint8_t *ram, addr_t l0, addr_t l1, addr_t l2, addr_t l3, addr_t va, addr_t pa);
void map_aarch64_4kb_block_l1(uint8_t *ram, addr_t l0, addr_t l1, addr_t va, addr_t pa);
void map_aarch64_4kb_block_l2(uint8_t *ram, addr_t l0, addr_t l1, addr_t l2, addr_t va, addr_t pa);

/* Helper to write a temp file with given contents; caller unlinks and frees path */
char *write_temp_fixture(const char *suffix, const char *content, size_t len);

#endif /* LIBVMI_TEST_HELPERS_H */
