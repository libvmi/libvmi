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
#include <libvmi/libvmi.h>
#include "check_tests.h"

TCase *print_tcase(void);
TCase *util_tcase(void);
TCase *write_tcase(void);
TCase *events_tcase(void);
TCase *json_profiles_tcase(void);
TCase *arch_pagetables_tcase(void);
TCase *linux_offline_tcase(void);
TCase *windows_offline_tcase(void);
TCase *xen_events_unit_tcase(void);
TCase *core_extra_tcase(void);

int main(void)
{
    int number_failed = 0;
    Suite *s = suite_create("LibVMI Unit");

    suite_add_tcase(s, print_tcase());
    suite_add_tcase(s, util_tcase());
    suite_add_tcase(s, write_tcase());
    suite_add_tcase(s, events_tcase());
    suite_add_tcase(s, json_profiles_tcase());
    suite_add_tcase(s, arch_pagetables_tcase());
    suite_add_tcase(s, linux_offline_tcase());
    suite_add_tcase(s, windows_offline_tcase());
    suite_add_tcase(s, xen_events_unit_tcase());
    suite_add_tcase(s, core_extra_tcase());

    SRunner *sr = srunner_create(s);
    srunner_run_all(sr, CK_VERBOSE);
    number_failed = srunner_ntests_failed(sr);
    srunner_free(sr);
    return (number_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
