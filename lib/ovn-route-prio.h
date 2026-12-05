/*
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

#ifndef OVN_ROUTE_PRIO_H
#define OVN_ROUTE_PRIO_H 1

#include <stdint.h>

#include "lib/ovn-util.h"

enum ovn_route_source {
    /* The route is directly connected to the logical router. */
    OVN_ROUTE_SOURCE_CONNECTED,
    /* The route is derived from a northbound static route entry. */
    OVN_ROUTE_SOURCE_STATIC,
    /* The route is dynamically learned by an ovn-controller. */
    OVN_ROUTE_SOURCE_LEARNED,
    /* The route is derived from a NAT's external IP. */
    OVN_ROUTE_SOURCE_NAT,
    /* The route is derived from a LB's VIP. */
    OVN_ROUTE_SOURCE_LB,
    /* The route is derived from out_port of connected logical router. */
    OVN_ROUTE_SOURCE_CONNECTED_AS_HOST,
    /* The route is derived from an ovn-controller and advertised to IC. */
    OVN_ROUTE_SOURCE_IC_DYNAMIC,
};

#define OVN_ROUTE_PRIO_OFFSET_MULTIPLIER 12
#define OVN_ROUTE_PRIO_OFFSET_PRIORITY_STATIC 10
#define OVN_ROUTE_PRIO_OFFSET_IC_LEARNED_CONNECTED_WITH_TABLEID 8
#define OVN_ROUTE_PRIO_OFFSET_CONNECTED 6
#define OVN_ROUTE_PRIO_OFFSET_STATIC 4
#define OVN_ROUTE_PRIO_OFFSET_REDISTRIBUTE 3
#define OVN_ROUTE_PRIO_OFFSET_LEARNED 2

#define OVN_ROUTE_PRIO_BASE_SHIFT ((MAX_PREFIX_LEN + 1) * \
                                   OVN_ROUTE_PRIO_OFFSET_MULTIPLIER)

/* Logical router ingress table numbers for IP routing.  Keep these equal
 * to the IP_ROUTING and IP_ROUTING_ECMP stages in northd.h.
 * route_learned_table_ids_assert() checks that at northd startup. */
#define OVN_LR_IN_IP_ROUTING_TABLE      16
#define OVN_LR_IN_IP_ROUTING_ECMP_TABLE 17

/* ECMP group ids are per logical router and stored in reg8[0..15].
 * ovn-northd assigns the ids in [1, OVN_NORTHD_ECMP_GROUP_ID_MAX], the ids
 * above are reserved for ovn-controller. */
#define OVN_NORTHD_ECMP_GROUP_ID_MAX 0x7fff

uint16_t ovn_route_calc_priority(int plen, enum ovn_route_source source,
                                 bool override_connected,
                                 bool is_src_route,
                                 bool has_protocol_match);

#endif /* OVN_ROUTE_PRIO_H */
