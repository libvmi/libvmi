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
#include <libvmi/events.h>
#include "check_tests.h"
#include "test_helpers.h"

static event_response_t dummy_cb(vmi_instance_t vmi, vmi_event_t *event)
{
    (void)vmi;
    (void)event;
    return VMI_EVENT_RESPONSE_NONE;
}

START_TEST(test_events_step_and_reg_mem_intr)
{
    uint8_t *ram = g_malloc0(16 * 1024);
    vmi_instance_t vmi = make_mock_vmi(ram, 16 * 1024, VMI_PM_IA32E, VMI_OS_LINUX);

    vmi_event_t reg_ev;
    SETUP_REG_EVENT(&reg_ev, CR3, VMI_REGACCESS_W, 0, dummy_cb);
    ck_assert_int_eq(vmi_register_event(vmi, &reg_ev), VMI_SUCCESS);
    ck_assert_int_eq(vmi_step_event(vmi, &reg_ev, 0, 1, dummy_cb), VMI_SUCCESS);

    vmi_event_t mem_ev;
    SETUP_MEM_EVENT(&mem_ev, 0x2, VMI_MEMACCESS_RW, dummy_cb, 0);
    ck_assert_int_eq(vmi_register_event(vmi, &mem_ev), VMI_SUCCESS);
    ck_assert_int_eq(vmi_step_event(vmi, &mem_ev, 0, 2, dummy_cb), VMI_SUCCESS);

    vmi_event_t mem_gen;
    SETUP_MEM_EVENT(&mem_gen, 0, VMI_MEMACCESS_X, dummy_cb, 1);
    mem_gen.mem_event.generic = 1;
    (void)vmi_register_event(vmi, &mem_gen);

    vmi_event_t intr_ev;
    SETUP_INTERRUPT_EVENT(&intr_ev, dummy_cb);
    ck_assert_int_eq(vmi_register_event(vmi, &intr_ev), VMI_SUCCESS);
    ck_assert_int_eq(vmi_step_event(vmi, &intr_ev, 0, 1, dummy_cb), VMI_SUCCESS);

    /* Duplicate step event on same vcpu with different step count */
    ck_assert_int_eq(vmi_step_event(vmi, &reg_ev, 1, 1, NULL), VMI_SUCCESS);

    /* Out of range vcpu */
    ck_assert_int_eq(vmi_step_event(vmi, &reg_ev, MAX_SINGLESTEP_VCPUS + 1, 1, dummy_cb), VMI_FAILURE);

    /* NULL checks */
    ck_assert_int_eq(vmi_step_event(NULL, &reg_ev, 0, 1, dummy_cb), VMI_FAILURE);

    /* Tear down exercises events_destroy across reg/mem/intr/ss/step_events */
    /* Tear down step_events single-step allocations created by vmi_step_event */
    if (vmi->ss_events) {
        GHashTableIter iter;
        gpointer key, val;
        g_hash_table_iter_init(&iter, vmi->ss_events);
        while (g_hash_table_iter_next(&iter, &key, &val)) {
            g_slice_free(vmi_event_t, val);
        }
    }
    free_mock_vmi(vmi);
    g_free(ram);
}
END_TEST

START_TEST(test_events_clear_and_destroy_during_callback)
{
    uint8_t *ram = g_malloc0(16 * 1024);
    vmi_instance_t vmi = make_mock_vmi(ram, 16 * 1024, VMI_PM_IA32E, VMI_OS_LINUX);

    vmi_event_t ss_ev;
    SETUP_SINGLESTEP_EVENT(&ss_ev, 0, dummy_cb, 1);
    ck_assert_int_eq(vmi_register_event(vmi, &ss_ev), VMI_SUCCESS);

    vmi_event_t reg_ev;
    SETUP_REG_EVENT(&reg_ev, CR0, VMI_REGACCESS_W, 0, dummy_cb);
    ck_assert_int_eq(vmi_register_event(vmi, &reg_ev), VMI_SUCCESS);

    vmi_event_t mem_ev;
    SETUP_MEM_EVENT(&mem_ev, 0x3, VMI_MEMACCESS_W, dummy_cb, 0);
    ck_assert_int_eq(vmi_register_event(vmi, &mem_ev), VMI_SUCCESS);

    vmi_event_t intr_ev;
    SETUP_INTERRUPT_EVENT(&intr_ev, dummy_cb);
    ck_assert_int_eq(vmi_register_event(vmi, &intr_ev), VMI_SUCCESS);

    /* Step event failure path when driver start_single_step fails */
    get_mock_state(vmi)->next_start_ss_rc = VMI_FAILURE;
    ck_assert_int_eq(vmi_step_event(vmi, &reg_ev, 0, 1, dummy_cb), VMI_FAILURE);
    get_mock_state(vmi)->next_start_ss_rc = VMI_SUCCESS;

    /* Deferred clear while in callback */
    vmi->event_callback = 1;
    ck_assert_int_eq(vmi_clear_event(vmi, &reg_ev, NULL), VMI_SUCCESS);
    vmi->event_callback = 0;

    free_mock_vmi(vmi);
    g_free(ram);
}
END_TEST


START_TEST(test_step_and_reg_events_callback)
{
    uint8_t *ram = g_malloc0(16 * 1024);
    vmi_instance_t vmi = make_mock_vmi(ram, 16 * 1024, VMI_PM_IA32E, VMI_OS_LINUX);

    vmi_event_t reg_ev;
    SETUP_REG_EVENT(&reg_ev, CR3, VMI_REGACCESS_W, 0, dummy_cb);
    ck_assert_int_eq(vmi_step_event(vmi, &reg_ev, 0, 2, dummy_cb), VMI_SUCCESS);

    vmi_event_t mem_ev;
    SETUP_MEM_EVENT(&mem_ev, 0x2, VMI_MEMACCESS_RW, dummy_cb, 0);
    ck_assert_int_eq(vmi_step_event(vmi, &mem_ev, 0, 1, dummy_cb), VMI_SUCCESS);

    /* Grab the internal single-step event registered by vmi_step_event */
    vmi_event_t *ss = vmi_get_singlestep_event(vmi, 0);
    ck_assert_ptr_nonnull(ss);

    /* First callback: mem_ev finishes (steps==1 -> re-registers), reg_ev decrements (2->1) */
    ss->vcpu_id = 0;
    ss->callback(vmi, ss);

    /* Second callback: reg_ev finishes (1->0 -> re-registers) and frees internal ss */
    ss->callback(vmi, ss);

    /* Also test step_and_reg_events on vcpu 1 with a failing re-register */
    vmi_event_t reg_ev2;
    SETUP_REG_EVENT(&reg_ev2, CR0, VMI_REGACCESS_W, 0, dummy_cb);
    ck_assert_int_eq(vmi_step_event(vmi, &reg_ev2, 1, 1, NULL), VMI_SUCCESS);
    vmi_event_t *ss2 = vmi_get_singlestep_event(vmi, 1);
    ck_assert_ptr_nonnull(ss2);
    ss2->vcpu_id = 1;
    ss2->callback(vmi, ss2);

    /* Clean up any remaining ss_events entries allocated by vmi_step_event */
    if (vmi->ss_events) {
        GHashTableIter iter;
        gpointer key, val;
        g_hash_table_iter_init(&iter, vmi->ss_events);
        while (g_hash_table_iter_next(&iter, &key, &val)) {
            g_slice_free(vmi_event_t, val);
        }
    }
    free_mock_vmi(vmi);
    g_free(ram);
}
END_TEST

TCase *events_tcase(void)
{
    TCase *tc_events = tcase_create("LibVMI Events");
    tcase_add_test(tc_events, test_events_step_and_reg_mem_intr);
    tcase_add_test(tc_events, test_events_clear_and_destroy_during_callback);
    tcase_add_test(tc_events, test_step_and_reg_events_callback);
    return tc_events;
}
