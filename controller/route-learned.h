/*
 * Copyright (c) 2026 NVIDIA CORPORATION.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at:
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef ROUTE_LEARNED_H
#define ROUTE_LEARNED_H 1

#include <stdbool.h>

#include "openvswitch/hmap.h"
#include "openvswitch/uuid.h"
#include "ovsdb-idl.h"
#include "ofctrl.h"
#include "ovn-sb-idl.h"
#include "unixctl.h"

struct vector;

struct ovsdb_idl_index;
struct re_nl_received_route_node;

/* If 'chassis_local' is true, the routes are installed as OpenFlow on this
 * chassis.  If 'sb_sync' is true, they are written to SB Learned_Route by
 * route_learned_sb_sync(), marked with the OVN_LR_CHASSIS_LOCAL_KEY external
 * id if they are also installed here. */
void route_learned_sync(const struct vector *learned_routes,
                        const struct sbrec_datapath_binding *datapath,
                        const struct smap *bound_ports,
                        struct ovsdb_idl_index *sbrec_port_binding_by_name,
                        bool chassis_local, bool sb_sync);

/* Mark every in-memory learned route stale.  Call before a sync pass, then
 * call route_learned_remove_stale() after so datapaths that left
 * dynamic-routing lose their routes. */
void route_learned_mark_all_stale(void);
/* Mark learned routes of one datapath stale.  Used when only that datapath's
 * kernel table is resynced. */
void route_learned_mark_datapath_stale(int64_t dp_key);
void route_learned_remove_stale(void);

/* Makes the SB Learned_Route rows of the ports bound to 'chassis' match the
 * learned routes that are synced to SB.  Returns false if rows need to be
 * changed but 'ovnsb_idl_txn' is NULL. */
bool route_learned_sb_sync(struct ovsdb_idl_txn *ovnsb_idl_txn,
                           const struct sbrec_learned_route_table *,
                           const struct sbrec_chassis *chassis,
                           struct ovsdb_idl_index *sbrec_port_binding_by_name);

/* If reinstall_all is true, (re)install flows for every group into a
 * freshly cleared desired flow table.  Otherwise only update groups marked
 * dirty since the last of_run.
 *
 * Returns true when the desired flow table changed. */
bool route_learned_of_run(struct ovn_desired_flow_table *flow_table,
                          struct ovn_extend_table *group_table,
                          bool reinstall_all);

void route_learned_list(struct unixctl_conn *conn, int argc,
                        const char *argv[], void *data OVS_UNUSED);

void route_learned_destroy(void);

#endif /* ROUTE_LEARNED_H */
