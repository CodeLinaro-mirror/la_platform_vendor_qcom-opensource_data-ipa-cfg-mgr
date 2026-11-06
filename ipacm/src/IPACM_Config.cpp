/*
 * Copyright (c) 2013-2021, The Linux Foundation. All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are
 * met:
 *    * Redistributions of source code must retain the above copyright
 *      notice, this list of conditions and the following disclaimer.
 *    * Redistributions in binary form must reproduce the above
 *      copyright notice, this list of conditions and the following
 *      disclaimer in the documentation and/or other materials provided
 *      with the distribution.
 *    * Neither the name of The Linux Foundation nor the names of its
 *      contributors may be used to endorse or promote products derived
 *      from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED "AS IS" AND ANY EXPRESS OR IMPLIED
 * WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
 * MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NON-INFRINGEMENT
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR
 * BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
 * WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE
 * OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN
 * IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 * Changes from Qualcomm Technologies, Inc. are provided under the following license:
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 * SPDX-License-Identifier: BSD-3-Clause-Clear.
 */
/*!
		@file
		IPACM_Config.cpp

		@brief
		This file implements the IPACM Configuration from XML file

		@Author
		Skylar Chang

*/
#include <IPACM_Config.h>
#include <IPACM_Log.h>
#include <IPACM_Netlink.h>
#include <IPACM_Iface.h>
#include <sys/ioctl.h>
#include <fcntl.h>
#include <string.h>
#include <errno.h>

IPACM_Config *IPACM_Config::pInstance = NULL;
const char *IPACM_Config::DEVICE_NAME = "/dev/ipa";
const char *IPACM_Config::DEVICE_NAME_ODU = "/dev/odu_ipa_bridge";

#define __stringify(x...) #x

#ifdef FEATURE_IPA_ANDROID
#define IPACM_CONFIG_FILE "/etc/IPACM_cfg.xml"
#else
#ifdef DATA_CONFIG_DIR_PATH
#define IPACM_CONFIG_FILE DATA_CONFIG_DIR_PATH"/ipa/IPACM_cfg.xml"
#else
#define IPACM_CONFIG_FILE "/etc/data/ipa/IPACM_cfg.xml"
#endif
#endif
#ifdef DATA_CONFIG_DIR_PATH
#define IPACM_SWALLOW_FILE DATA_CONFIG_DIR_PATH"/ipa/ipa_filter_cfg.xml"
#else
#define IPACM_SWALLOW_FILE "/etc/data/ipa/ipa_filter_cfg.xml"
#endif


const char *ipacm_event_name[] = {
	__stringify(IPA_CFG_CHANGE_EVENT),                     /* NULL */
	__stringify(IPA_PRIVATE_SUBNET_CHANGE_EVENT),          /* ipacm_event_data_fid */
	__stringify(IPA_FIREWALL_CHANGE_EVENT),                /* NULL */
	__stringify(IPA_SWALLOW_CHANGE_EVENT),                 /* NULL */
	__stringify(IPA_SWALLOW_PDN_UPDATE),                   /* NULL */
	__stringify(IPA_LINK_UP_EVENT),                        /* ipacm_event_data_fid */
	__stringify(IPA_LINK_DOWN_EVENT),                      /* ipacm_event_data_fid */
	__stringify(IPA_USB_LINK_UP_EVENT),                    /* ipacm_event_data_fid */
	__stringify(IPA_BRIDGE_LINK_UP_EVENT),                 /* ipacm_event_data_all */
	__stringify(IPA_WAN_EMBMS_LINK_UP_EVENT),              /* ipacm_event_data_mac */
	__stringify(IPA_ADDR_ADD_EVENT),                       /* ipacm_event_data_addr */
	__stringify(IPA_ADDR_DEL_EVENT),                       /* no use */
	__stringify(IPA_ROUTE_ADD_EVENT),                      /* ipacm_event_data_addr */
	__stringify(IPA_ROUTE_DEL_EVENT),                      /* ipacm_event_data_addr */
	__stringify(IPA_WAN_UPSTREAM_ROUTE_ADD_EVENT),         /* ipacm_event_data_fid */
	__stringify(IPA_WAN_UPSTREAM_ROUTE_DEL_EVENT),         /* ipacm_event_data_fid */
	__stringify(IPA_WLAN_AP_LINK_UP_EVENT),                /* ipacm_event_data_mac */
	__stringify(IPA_WLAN_STA_LINK_UP_EVENT),               /* ipacm_event_data_mac */
	__stringify(IPA_WLAN_LINK_DOWN_EVENT),                 /* ipacm_event_data_mac */
	__stringify(IPA_WLAN_CLIENT_ADD_EVENT),                /* ipacm_event_data_mac */
	__stringify(IPA_WLAN_CLIENT_ADD_EVENT_EX),             /* ipacm_event_data_wlan_ex */
	__stringify(IPA_WLAN_CLIENT_DEL_EVENT),                /* ipacm_event_data_mac */
	__stringify(IPA_WLAN_CLIENT_POWER_SAVE_EVENT),         /* ipacm_event_data_mac */
	__stringify(IPA_WLAN_CLIENT_RECOVER_EVENT),            /* ipacm_event_data_mac */
	__stringify(IPA_NEW_NEIGH_EVENT),                      /* ipacm_event_data_all */
	__stringify(IPA_DEL_NEIGH_EVENT),                      /* ipacm_event_data_all */
	__stringify(IPA_NEIGH_CLIENT_IP_ADDR_ADD_EVENT),       /* ipacm_event_data_all */
	__stringify(IPA_NEIGH_CLIENT_IP_ADDR_DEL_EVENT),       /* ipacm_event_data_all */
	__stringify(IPA_SW_ROUTING_ENABLE),                    /* NULL */
	__stringify(IPA_SW_ROUTING_DISABLE),                   /* NULL */
	__stringify(IPA_PROCESS_CT_MESSAGE),                   /* ipacm_ct_evt_data */
	__stringify(IPA_PROCESS_CT_MESSAGE_V6),                /* ipacm_ct_evt_data */
	__stringify(IPA_LAN_TO_LAN_NEW_CONNECTION),            /* ipacm_event_connection */
	__stringify(IPA_LAN_TO_LAN_DEL_CONNECTION),            /* ipacm_event_connection */
	__stringify(IPA_WLAN_SWITCH_TO_SCC),                   /* No Data */
	__stringify(IPA_WLAN_SWITCH_TO_MCC),                   /* No Data */
	__stringify(IPA_CRADLE_WAN_MODE_SWITCH),               /* ipacm_event_cradle_wan_mode */
	__stringify(IPA_WAN_XLAT_CONNECT_EVENT),               /* ipacm_event_data_fid */
	__stringify(IPA_TETHERING_STATS_UPDATE_EVENT),         /* ipacm_event_data_fid */
	__stringify(IPA_NETWORK_STATS_UPDATE_EVENT),           /* ipacm_event_data_fid */
#ifdef FEATURE_IPACM_PER_CLIENT_STATS
	__stringify(IPA_LAN_CLIENT_CONNECT_EVENT),             /* ipacm_event_data_mac */
	__stringify(IPA_LAN_CLIENT_DISCONNECT_EVENT),          /* ipacm_event_data_mac */
	__stringify(IPA_LAN_CLIENT_UPDATE_EVENT),              /* ipacm_event_data_mac */
#endif
	__stringify(IPA_WAN_GW_ADDR_ADD_EVENT),                /* ipacm_event_data_addr */
	__stringify(IPA_EXTERNAL_EVENT_MAX),
	__stringify(IPA_WLAN_BRIDGE_UPDATE_EVENT),             /* ipacm_event_data_all */
	__stringify(IPA_HANDLE_WAN_UP),                        /* ipacm_event_iface_up  */
	__stringify(IPA_HANDLE_WAN_DOWN),                      /* ipacm_event_iface_up  */
	__stringify(IPA_HANDLE_WAN_UP_V6),                     /* NULL */
	__stringify(IPA_HANDLE_WAN_DOWN_V6),                   /* NULL */
	__stringify(IPA_HANDLE_WAN_UP_TETHER),                 /* ipacm_event_iface_up_tehter */
	__stringify(IPA_HANDLE_WAN_DOWN_TETHER),               /* ipacm_event_iface_up_tehter */
	__stringify(IPA_HANDLE_WAN_UP_V6_TETHER),              /* ipacm_event_iface_up_tehter */
	__stringify(IPA_HANDLE_WAN_DOWN_V6_TETHER),            /* ipacm_event_iface_up_tehter */
	__stringify(IPA_HANDLE_WAN_ADDR_ADD_V6),               /* ipacm_event_iface_up */
	__stringify(IPA_HANDLE_LAN_WLAN_UP),                   /* ipacm_event_iface_up */
	__stringify(IPA_HANDLE_LAN_WLAN_UP_V6),                /* ipacm_event_iface_up */
	__stringify(IPA_ETH_BRIDGE_IFACE_UP),                  /* ipacm_event_eth_bridge*/
	__stringify(IPA_ETH_BRIDGE_IFACE_DOWN),                /* ipacm_event_eth_bridge*/
	__stringify(IPA_ETH_BRIDGE_CLIENT_ADD),                /* ipacm_event_eth_bridge*/
	__stringify(IPA_ETH_BRIDGE_CLIENT_DEL),                /* ipacm_event_eth_bridge*/
	__stringify(IPA_CLIENT_CROSS_PRC_CTX),         /* ipacm_event_eth_bridge*/
	__stringify(IPA_ETH_BRIDGE_WLAN_SCC_MCC_SWITCH),       /* ipacm_event_eth_bridge*/
#ifdef FEATURE_VLAN_MPDN
	__stringify(IPA_ETH_BRIDGE_ADD_VLAN_ID),               /* ipacm_event_eth_bridge*/
	__stringify(IPA_ETH_BRIDGE_DEL_VLAN_ID),               /* ipacm_event_eth_bridge*/
#endif
	__stringify(IPA_LAN_DELETE_SELF),                      /* ipacm_event_data_fid */
#ifdef FEATURE_L2TP
	__stringify(IPA_ADD_L2TP_CLIENT),                      /* ipacm_event_data_all */
	__stringify(IPA_DEL_L2TP_CLIENT),                      /* ipacm_event_data_all */
#ifdef IPA_L2TP_TUNNEL_UDP
	__stringify(IPA_ROUTE_DEL_L2TP_VLAN_EVENT),            /* ipacm_event_route_vlan */
	__stringify(IPA_HANDLE_WAN_L2TP_VLAN_DOWN),            /* ipacm_event_route_vlan */
#endif
#endif
#ifdef FEATURE_VLAN_MPDN
	__stringify(IPA_PREFIX_CHANGE_EVENT),                  /* ipacm_event_data_fid */
	__stringify(IPA_ROUTE_ADD_VLAN_PDN_EVENT),             /* ipacm_event_route_vlan */
	__stringify(IPA_HANDLE_WAN_VLAN_PDN_UP),               /* ipacm_event_vlan_pdn */
	__stringify(IPA_HANDLE_WAN_VLAN_PDN_DOWN),             /* ipacm_event_vlan_pdn */
	__stringify(IPA_NOTIFY_VLAN_UP),                       /* ipacm_event_data_vlan */
#endif
#ifdef FEATURE_SOCKSv5
	__stringify(IPA_HANDLE_SOCKSv5_UP),                    /* ipacm_event_connection */
	__stringify(IPA_HANDLE_SOCKSv5_READY),                 /* ipacm_event_connection */
	__stringify(IPA_HANDLE_SOCKSv5_DOWN),                  /* NULL */
	__stringify(IPA_ADD_SOCKSv5_CONN),                     /* ipa_socksv5_msg */
	__stringify(IPA_DEL_SOCKSv5_CONN),                     /* ipa_socksv5_msg */
	__stringify(IPA_UPDATE_SOCKSv5_v6_CONN),               /* NULL */
#endif
	__stringify(IPA_ADD_BRIDGE_VLAN_PHY_INTF),             /* Handle vlan details add for physical interface.  */
	__stringify(IPA_ADD_BRIDGE_VLAN_BR_INTF),              /* Handle vlan-bridge details add for bridge interface. */
	__stringify(IPA_HANDLE_MACSEC_ADD),                    /* ipa_macsec_map. */
	__stringify(IPA_HANDLE_MACSEC_DEL),                    /* ipa_macsec_map. */
	__stringify(IPA_CLEAN_NEIGHBOR_CACHE),                 /* ipacm_event_data_all */
	__stringify(IPA_LAN_CLIENT_ADD_EVENT),                 /* ipa lan2lan offload for static ip */
	__stringify(IPA_LAN_CLIENT_DEL_EVENT),                 /* ipa lan2lan offload for static ip */
	__stringify(IPA_IP_PASS_UPDATE_EVENT),                 /* ipacm_ip_pass_pdn_info */
	__stringify(IPA_HANDLE_IP_PASS_PDN_INFO_UPDATE_EVENT), /* Handle PDN info update.*/
	__stringify(IPA_QOS_RULE_ADD_EVENT),                   /* ipacm_qos_rule_add_event */
	__stringify(IPA_QOS_RULE_DEL_EVENT),                   /* ipacm_qos_rule_del_event */
	__stringify(IPA_QOS_RULE_FLUSH_EVENT),                 /* ipacm_qos_rule_flush_event */
	__stringify(IPA_DUMMY_VLAN_DOWN_EVENT),              /* ipacm_event_route_vlan */
	__stringify(IPA_NOTIFY_VLAN_DOWN),                    /* ipacm_event_data_vlan */
	__stringify(IPA_CFG_WLAN_MODE_CHANGE_EVENT),         /* NULL */
	__stringify(IPACM_EVENT_MAX),
};

IPACM_Config::IPACM_Config()
{
	iface_table = NULL;
	alg_table = NULL;
	pNatIfaces = NULL;
	sw_filter_cfg = NULL;
	memset(&ipa_client_rm_map_tbl, 0, sizeof(ipa_client_rm_map_tbl));
	memset(&ipa_rm_tbl, 0, sizeof(ipa_rm_tbl));
	ipa_rm_a2_check=0;
	ipacm_odu_enable = false;
	ipacm_ipanat_log_enable = false;
#ifdef FEATURE_IPACM_PER_CLIENT_STATS
	ipacm_lan_stats_enable = false;
	ipacm_lan_stats_enable_set = false;
	pthread_mutex_init(&stats_client_info_lock, NULL);
#ifdef IPA_HW_FNR_STATS
	memset(&fnr_counters, 0, sizeof(fnr_counters));
	memset(cnt_idx, 0, sizeof(cnt_idx));
	hw_fnr_stats_support = false;
	pthread_mutex_init(&cnt_idx_lock, NULL);
#endif //IPA_HW_FNR_STATS
#endif
	ipv6_nat_enable = false;
	ipacm_odu_router_mode = false;
	ipa_num_wlan_guest_ap = 0;

	eth_wan_iface_table_idx = -1;
	ipa_num_ipa_interfaces = 0;
	ipa_num_private_subnet = 0;
	ipa_num_alg_ports = 0;
	ipa_nat_memtype = DEFAULT_NAT_MEMTYPE;
	ipa_nat_max_entries = 0;
	ipa_ipv6ct_max_entries = 0;
	ipa_nat_iface_entries = 0;
	ipa_sw_rt_enable = false;
	ipa_bridge_enable = false;
	isMCC_Mode = false;
#ifdef IPA_L2TP_TUNNEL_UDP
	num_ipa_l2tp_tunnel = 0;
	num_ipa_l2tp_session = 0;
#endif
	ipa_max_valid_rm_entry = 0;
	ipacm_l2tp_enable = 0;
	ipacm_mpdn_enable = TRUE;   /* default setting as mpdn enable/l2tp disable */
	ipacm_socksv5_enable = false;
	ipacm_qos_enable = false;

	memset(&rt_tbl_default_v4, 0, sizeof(rt_tbl_default_v4));
	memset(&rt_tbl_lan_v4, 0, sizeof(rt_tbl_lan_v4));
	memset(&rt_tbl_wan_v4, 0, sizeof(rt_tbl_wan_v4));
	memset(&rt_tbl_v6, 0, sizeof(rt_tbl_v6));
	memset(&rt_tbl_wan_v6, 0, sizeof(rt_tbl_wan_v6));
	memset(&rt_tbl_wan_dl, 0, sizeof(rt_tbl_wan_dl));
	memset(&rt_tbl_odu_v4, 0, sizeof(rt_tbl_odu_v4));
	memset(&rt_tbl_odu_v6, 0, sizeof(rt_tbl_odu_v6));

	memset(&ext_prop_v4, 0, sizeof(ext_prop_v4));
	memset(&ext_prop_v6, 0, sizeof(ext_prop_v6));

	qmap_id = ~0;

	memset(flt_rule_count_v4, 0, IPA_CLIENT_MAX*sizeof(int));
	memset(flt_rule_count_v6, 0, IPA_CLIENT_MAX*sizeof(int));
	memset(bridge_mac, 0, IPA_MAC_ADDR_SIZE);
#if defined(FEATURE_SOCKSv5) && defined (IPA_SOCKV5_EVENT_MAX)
	socksv5_v4_pdn = 0;
	socksv5_v6_pdn = 0;
	total_pdn_ipv6_in_use = 0;
	memset(socksv5_client_v6_addr, 0, 4*sizeof(uint32_t));
	memset(pdn_ipv4, 0, IPA_MAX_NUM_HW_PDNS*sizeof(int));
	memset(pdn_ipv6, 0, IPA_MAX_NUM_HW_PDNS*4*sizeof(int));
	memset(pdn_ipv6_in_use, 0, IPA_MAX_NUM_HW_PDNS*sizeof(int));
	memset(pdn_ipv6_wan_up, 0, IPA_MAX_NUM_HW_PDNS*sizeof(int));
#endif //defined(FEATURE_SOCKSv5) && defined (IPA_SOCKV5_ADD)
#ifdef FEATURE_VLAN_MPDN
	num_ipv6_prefixes = 0;
	num_no_offload_ipv6_prefix = 0;
	memset(ipa_ipv6_prefixes, 0, sizeof(ipa_ipv6_prefixes));
	memset(ipa_no_offload_ipv6_prefixes, 0, sizeof(ipa_no_offload_ipv6_prefixes));
	memset(vlan_bridges, 0, IPA_MAX_NUM_BRIDGES * sizeof(vlan_bridges[0]));
	memset(vlan_devices, 0, IPA_VLAN_IF_MAX * sizeof(vlan_devices[0]));
	memset(ip_pass_mpdn_table, 0, sizeof(ip_pass_mpdn_table));
	pthread_mutex_init(&ip_pass_mpdn_lock, NULL);
	pthread_mutex_init(&get_vlan_association_lock, NULL);
#endif
#if defined(FEATURE_L2TP) || defined(FEATURE_VLAN_MPDN)
	pthread_mutex_init(&vlan_l2tp_lock, NULL);
#endif
	pthread_mutex_init(&nat_iface_lock, NULL);
	pthread_mutex_init(&qos_param_list_lock, NULL);
	pthread_mutex_init(&qos_param_list_lock, NULL);
	pthread_mutex_init(&ip_collision_lock, NULL);
	IPACM_LOG(IPACM_LOG_DEBUG, " create IPACM_Config constructor\n");
	return;
}

#if defined(FEATURE_IPACM_PER_CLIENT_STATS) && defined(IPA_HW_FNR_STATS)
static int ipacm_fnr_v2_ioctl(const int fd, unsigned int request, void *arg)
{
	if (!fd) {
		IPACM_LOG(IPACM_LOG_ERR, "Invalid fd!\n");
		return -EFAULT;
	}
	return ioctl(fd, request, arg);
}

static void dump_fnr_counters(const struct ipa_ioc_flt_rt_counter_alloc *fnr)
{
	if (!fnr)
		return;
	IPACM_LOG(IPACM_LOG_ERR, "hw hdl = %d\n"
		 "hw_num_counters = %u\n"
	 	 "hw_allow_less = %u\n, hw_start_id = %u\n",
		 fnr->hdl, fnr->hw_counter.num_counters, fnr->hw_counter.allow_less,
		 fnr->hw_counter.start_id);
	IPACM_LOG(IPACM_LOG_ERR, "sw hdl = %d\n"
		 "sw_num_counters = %u\n"
	 	 "sw_allow_less = %u\n, sw_start_id = %u\n",
		 fnr->hdl, fnr->sw_counter.num_counters, fnr->sw_counter.allow_less,
		 fnr->sw_counter.start_id);
}

int IPACM_Config::get_free_cnt_idx(void)
{
	int i;

	for (i=0; i < IPA_MAX_FLT_RT_CLIENTS; i++) {
		if (cnt_idx[i].in_use ==  false) {
			cnt_idx[i].in_use = true;
			/* reset the counter index and counter index + 1 before sending it to client */
			ipacm_reset_hw_fnr_counters(cnt_idx[i].counter_index, cnt_idx[i].counter_index + 1);
			IPACM_LOG(IPACM_LOG_DEBUG, "Returned free index = %d\n", cnt_idx[i].counter_index);
			return cnt_idx[i].counter_index;
		}
	}
	IPACM_LOG(IPACM_LOG_ERR, "No free/unused index found.\n");
	return IPACM_FAILURE;
}

int IPACM_Config::ipacm_reset_hw_fnr_counters(const uint8_t start_id, const uint8_t end_id)
{
	struct ipa_ioc_flt_rt_query *query;
	int ret = IPACM_SUCCESS;
	int num_counters, i;

	int fd = open(DEVICE_NAME, O_RDWR);

	if (fd < 0) {
		IPACM_LOG(IPACM_LOG_ERR, "fnr: Failed to open /dev/ipa\n");
		return IPACM_FAILURE;
	}
	query = (struct ipa_ioc_flt_rt_query *)malloc(sizeof(struct ipa_ioc_flt_rt_query));
	if (!query)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate memory for fnr query\n");
		ret = -ENOMEM;
		goto fail;
	}

	/* Create a query with required params */
	query->start_id = start_id;
	query->end_id = end_id;
	query->reset = false;
	query->stats_size = sizeof(struct ipa_flt_rt_stats);
	num_counters = end_id - start_id + 1;

	query->stats = (uint64_t)calloc(num_counters, query->stats_size);
	if (!query->stats) {
		IPACM_LOG(IPACM_LOG_ERR, "fnr : Failed to allocate memory for query stats\n");
		free(query);
		ret = IPACM_FAILURE;
		goto fail;
	}
	/* For now just query the stats and print it here */
	if (fd  >= 0)
	{
		ret = ipacm_fnr_v2_ioctl(fd, IPA_IOC_FNR_COUNTER_QUERY, query);
		if (ret < 0)
			IPACM_LOG(IPACM_LOG_ERR, "IOCTL %d failed\n", IPA_IOC_FNR_COUNTER_QUERY);
	}

	free(query);
fail:
	close(fd);
	return ret;
}

/**
 * @param in: index : The counter index ranging between 0-127
 * This is expected to be , i.e. UL index
 * UL % 2 == 0
 * DL = UL + 1
 */
int IPACM_Config::reset_cnt_idx(int index, bool reset_all)
{
	int i;

	if (reset_all) {
		for (i = 0; i < IPA_MAX_FLT_RT_CLIENTS; i++)
			cnt_idx[i].in_use = false;
		ipacm_reset_hw_fnr_counters(fnr_counters.hw_counter.start_id,
			fnr_counters.hw_counter.start_id +
				fnr_counters.hw_counter.num_counters - 1);
	}else {
		for (i = 0; i <  IPA_MAX_FLT_RT_CLIENTS; i++) {
			if (cnt_idx[i].counter_index == index &&
				cnt_idx[i].in_use) {
				cnt_idx[i].in_use = false;
				ipacm_reset_hw_fnr_counters(index, index + 1);
			}
		}
	}
	return IPACM_SUCCESS;
}

int IPACM_Config::ipacm_alloc_fnr_counters(struct ipa_ioc_flt_rt_counter_alloc *fnr_counters)
{
	int i, ret = 0;
	int nfd = open(DEVICE_NAME, O_RDWR);
	int counter_idx;

	if (nfd < 0) {
		IPACM_LOG(IPACM_LOG_ERR, "fnr: error opening device file\n");
		return IPACM_FAILURE;
	}

	fnr_counters->hw_counter.num_counters = IPA_MAX_FLT_RT_CLIENTS * 2;
	fnr_counters->hw_counter.allow_less = false;

	IPACM_LOG(IPACM_LOG_DEBUG, "Allocating %d counters, with start id %d\n", fnr_counters->hw_counter.num_counters,
		fnr_counters->hw_counter.start_id);
	/* reset all the counters after allocation */
	ret = ipacm_fnr_v2_ioctl(nfd, IPA_IOC_FNR_COUNTER_ALLOC, fnr_counters);
	if (ret < 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to execute ioctl %d\n", IPA_IOC_FNR_COUNTER_ALLOC);
		goto bail;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "Reset counters after allocation, start %u %u\n",
			fnr_counters->hw_counter.start_id, fnr_counters->hw_counter.start_id + fnr_counters->hw_counter.num_counters - 1);
	if (ipacm_reset_hw_fnr_counters(fnr_counters->hw_counter.start_id, fnr_counters->hw_counter.start_id + fnr_counters->hw_counter.num_counters - 1))
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to reset hw counters, should return fail here\n");
	} else
		IPACM_LOG(IPACM_LOG_DEBUG, "counter reset done\n");

	IPACM_LOG(IPACM_LOG_INFO, "Fnr counters allocated. Ret = %d, start id = %u\n", ret, fnr_counters->hw_counter.start_id);
	counter_idx = fnr_counters->hw_counter.start_id;
	memset(cnt_idx, 0xff, sizeof(cnt_idx));
	if (counter_idx == 0) {
			IPACM_LOG(IPACM_LOG_ERR, "Invalid counter id %u\n", counter_idx);
			ret = IPACM_FAILURE;
			goto bail;
	}
	for (i = 0; i < IPA_MAX_FLT_RT_CLIENTS; i++) {
		if (counter_idx > (fnr_counters->hw_counter.start_id + fnr_counters->hw_counter.num_counters)) {
			IPACM_LOG(IPACM_LOG_ERR, "Counter index not in range. Invalid start id %u, requested counters = %u\n",
				fnr_counters->hw_counter.start_id, fnr_counters->hw_counter.num_counters);
			memset(cnt_idx, 0xff, sizeof(cnt_idx));
			ret = IPACM_FAILURE;
			goto bail;
		}
		cnt_idx[i].in_use = false;
		cnt_idx[i].counter_index = counter_idx;
		counter_idx += 2;
	}
bail:
	close(nfd);
	return ret;
}

#endif //IPA_HW_FNR_STATS

int IPACM_Config::ReadSwAllow(void)
{
	/* Read IPACM Config file */
	char IPACM_swallow_file[IPA_MAX_FILE_LEN];
	IPACM_swallow_t *cfg;
	ipacm_cmd_q_data evt_data;

	cfg = (IPACM_swallow_t *)calloc(1, sizeof(IPACM_swallow_t));

	if(cfg == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Could not allocate cfg\n");
		return IPACM_FAILURE;
	}

	strlcpy(IPACM_swallow_file, IPACM_SWALLOW_FILE, sizeof(IPACM_swallow_file));

	IPACM_LOG(IPACM_LOG_DEBUG, "\n IPACM XML file is %s \n", IPACM_swallow_file);
	if (IPACM_SUCCESS == IPACM_read_swallow_xml(IPACM_swallow_file, cfg))
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "\n IPACM XML read OK \n");

		if(sw_filter_cfg == NULL)
			sw_filter_cfg = (IPACM_swallow_t *)calloc(1, sizeof(IPACM_swallow_t));

		if(sw_filter_cfg == NULL)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Could not allocate swallow cfg\n");
			free(cfg);
			return IPACM_FAILURE;
		}
		else if(!IPACM_Iface::ipacmcfg->ipacm_msgflt_enable)
		{
			IPACM_LOG(IPACM_LOG_ERR, "msg filtering feature is not enabled\n");
			free(cfg);
			free(sw_filter_cfg);
			cfg = NULL;
			sw_filter_cfg = NULL;
			return IPACM_FAILURE;
		}

		memset(sw_filter_cfg, 0, sizeof(IPACM_swallow_t));
		memcpy(sw_filter_cfg, cfg, sizeof(IPACM_swallow_t));
		free(cfg);

		/* Fetch PDN index for the sw allow pdns */
		evt_data.event = IPA_SWALLOW_PDN_UPDATE;
		evt_data.evt_data = NULL;

		/* Insert IPA_SWALLOW_PDN_UPDATE to command queue */
		IPACM_EvtDispatcher::PostEvt(&evt_data);

		return IPACM_SUCCESS;
	}
	else
	{
		IPACM_LOG(IPACM_LOG_ERR, "\n IPACM XML read failed \n");
		if(sw_filter_cfg)
		{
			free(sw_filter_cfg);
			sw_filter_cfg = NULL;
		}
		free(cfg);
		return IPACM_FAILURE;
	}
}

static bool ipacm_load_new_cfg_into_temp(IPACM_conf_t& cfg)
{
	memset(&cfg, 0, sizeof(cfg));
	char xml_path[IPA_MAX_FILE_LEN];
	strlcpy(xml_path, IPACM_CONFIG_FILE, sizeof(xml_path));
	IPACM_LOG(IPACM_LOG_INFO, "XML path: %s\n", xml_path);
	return (IPACM_SUCCESS == ipacm_read_cfg_xml(xml_path, &cfg));
}

static bool ipacm_is_only_wlanmode_change_to_internet(const ipa_ifi_dev_name_t* current_cfg_tbl,
	 int current_cfg_iface_cnt, const ipa_ifi_dev_name_t* new_cfg_iface_tbl,  int new_cfg_iface_cnt)
{
	bool res = false;
	if(current_cfg_iface_cnt != new_cfg_iface_cnt){
		return false;
	}
	IPACM_LOG(IPACM_LOG_DEBUG, "Current iface cnt : %d\n", current_cfg_iface_cnt);
	for (int i = 0; i < current_cfg_iface_cnt; ++i)
	{
		if (strncmp(current_cfg_tbl[i].iface_name, new_cfg_iface_tbl[i].iface_name, sizeof(current_cfg_tbl[i].iface_name)) == 0)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Checking for iface : %s\n", current_cfg_tbl[i].iface_name);

			if ((current_cfg_tbl[i].if_cat != new_cfg_iface_tbl[i].if_cat) ||
				(current_cfg_tbl[i].if_mode != new_cfg_iface_tbl[i].if_mode) ||
				(current_cfg_tbl[i].virtualIface != new_cfg_iface_tbl[i].virtualIface) ||
				(current_cfg_tbl[i].virtualIface &&
					strncmp(current_cfg_tbl[i].physDevName, new_cfg_iface_tbl[i].physDevName,
					sizeof(current_cfg_tbl[i].physDevName)) != 0))
			{
				return false;
			}

			if (current_cfg_tbl[i].wlan_mode != new_cfg_iface_tbl[i].wlan_mode)
			{
				if(new_cfg_iface_tbl[i].wlan_mode == INTERNET)
				{
					res = true;
				}
				else
				{
					return false;
				}
			}
		}
		else
		{
			return false;
		}
	}
	return res;
}

static CfgChanges ipacm_compute_changes_in_new_cfg(const IPACM_conf_t& new_cfg, IPACM_Config* current_cfg)
{
	CfgChanges ch;
	const int configured_iface_count = current_cfg->ipa_num_ipa_interfaces - 1;

	IPACM_LOG(IPACM_LOG_DEBUG, "checking ig only Wlan mode is changed:\n");
	if (ipacm_is_only_wlanmode_change_to_internet(current_cfg->iface_table, configured_iface_count,
		new_cfg.iface_config.iface_entries, new_cfg.iface_config.num_iface_entries))
	{
		ch.onlyWlanModeChanged = true;
	}
	else
	{
		ch.requiresFullConfigReload = true;
	}
	return ch;
}

void IPACM_Config::ipacm_reload_wlan_mode_config_inplace(const IPACM_conf_t& new_cfg)
{
	for(int i =0; i< ipa_num_ipa_interfaces; ++i)
	{
		if (strncmp(iface_table[i].iface_name, new_cfg.iface_config.iface_entries[i].iface_name, sizeof(iface_table[i].iface_name)) == 0)
		{
			if (iface_table[i].wlan_mode != new_cfg.iface_config.iface_entries[i].wlan_mode)
			{
				if(new_cfg.iface_config.iface_entries[i].wlan_mode == INTERNET)
				{
					iface_table[i].wlan_mode = INTERNET;
					IPACM_LOG(IPACM_LOG_INFO, "Wlan mode changed to INTERNET for iface : %s\n", iface_table[i].iface_name);
				}
			}
		}
	}
	return;
}

void IPACM_Config::HandleCfgChangeFromFile()
{
	IPACM_conf_t new_cfg{};
	if (!ipacm_load_new_cfg_into_temp(new_cfg))
	{
		IPACM_LOG(IPACM_LOG_ERR, "Config parse failed; posting full reload for safety\n");
		ipacm_cmd_q_data evt{}; evt.event = IPA_CFG_CHANGE_EVENT;
		IPACM_EvtDispatcher::PostEvt(&evt);
		return;
	}

	CfgChanges ch = ipacm_compute_changes_in_new_cfg(new_cfg, this);

	if(ch.onlyWlanModeChanged && !ch.requiresFullConfigReload){
		ipacm_reload_wlan_mode_config_inplace(new_cfg);
		ipacm_cmd_q_data evt{};
		evt.event = IPA_CFG_WLAN_MODE_CHANGE_EVENT;
		evt.evt_data = NULL;
		IPACM_LOG(IPACM_LOG_INFO, "Posting IPA_CFG_WLAN_MODE_CHANGE_EVENT as only wlan mode config is changed)\n");
		IPACM_EvtDispatcher::PostEvt(&evt);
		return;
	}

	if (ch.requiresFullConfigReload)
	{
		ipacm_cmd_q_data evt{};
		evt.event = IPA_CFG_CHANGE_EVENT;
		evt.evt_data = NULL;
		IPACM_LOG(IPACM_LOG_INFO, "Posting IPA_CFG_CHANGE_EVENT (topological or structural config changed)\n");
		IPACM_EvtDispatcher::PostEvt(&evt);
		return;
	}

	IPACM_LOG(IPACM_LOG_INFO, "No effective semantic change; nothing to do.\n");
}

int IPACM_Config::Init(void)
{
	static bool already_reset = false;
	/* Read IPACM Config file */
	char	IPACM_config_file[IPA_MAX_FILE_LEN];
	IPACM_conf_t	*cfg;

	struct statvfs stat;
	int64_t available_partition_size_bytes = 0;
	int64_t quota_allowed_size_bytes = 0;
	char ipacm_log_file[IPA_MAX_FILE_LEN];
	char *ipacm_log_dir = NULL;

	cfg = (IPACM_conf_t *)malloc(sizeof(IPACM_conf_t));
	if(cfg == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to allocate cfg memory.\n");
		return IPACM_FAILURE;
	}
	uint32_t subnet_addr;
	int i, ret = IPACM_SUCCESS;
	struct in_addr in_addr_print;

	m_fd = open(DEVICE_NAME, O_RDWR);
	if (0 > m_fd)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed opening %s.\n", DEVICE_NAME);
	}

	ver = GetIPAVer(true);

	if ( ! already_reset )
	{
		if ( ResetClkVote() == 0 )
		{
			already_reset = true;
		}
	}

#ifdef FEATURE_VLAN_MPDN
	get_vlan_mode_ifaces();
#endif

	strlcpy(IPACM_config_file, IPACM_CONFIG_FILE, sizeof(IPACM_config_file));

	IPACM_LOG(IPACM_LOG_INFO, "\n IPACM XML file is %s \n", IPACM_config_file);
	if (IPACM_SUCCESS == ipacm_read_cfg_xml(IPACM_config_file, cfg))
	{
		IPACM_LOG(IPACM_LOG_INFO, "\n IPACM XML read OK \n");
	}
	else
	{
		IPACM_LOG(IPACM_LOG_ERR, "\n IPACM XML read failed \n");
		ret = IPACM_FAILURE;
		goto fail;
	}

	if(cfg->ipacm_log_timestamp_enable == 0 || cfg->ipacm_log_timestamp_enable == 1)
	{
		IPACM_LOG(IPACM_LOG_INFO, "ipacm timestamp enable is %d\n", cfg->ipacm_log_timestamp_enable);
		ipacm_log_timestamp_enable = cfg->ipacm_log_timestamp_enable;
	}
	else {
		IPACM_LOG(IPACM_LOG_ERR, "Invalid timestamp enable value provided:%d, Setting default log level\n", cfg->ipacm_log_timestamp_enable);
		ipacm_log_timestamp_enable = IPACM_DEF_LOG_TIMESTAMP_ENABLE;
	}

	if(cfg->ipacm_qxdm_log_enable == 0 || cfg->ipacm_qxdm_log_enable == 1)
	{
		IPACM_LOG(IPACM_LOG_INFO, "ipacm qxdm log enable is %d\n", cfg->ipacm_qxdm_log_enable);
		ipacm_qxdm_log_enable = cfg->ipacm_qxdm_log_enable;
	}
	else {
		IPACM_LOG(IPACM_LOG_ERR, "Invalid qxdm log enable value provided:%d, Setting default log level\n", cfg->ipacm_qxdm_log_enable);
		ipacm_qxdm_log_enable = IPACM_DEF_QXDM_LOG_ENABLE;
	}

	ipacm_ipanat_log_enable = cfg->ipacm_ipanat_log_enable;
	IPACM_LOG(IPACM_LOG_INFO, "ipacm ipanat log enable is %d\n", ipacm_ipanat_log_enable);

	if(cfg->max_file_size_quota > 100)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Invalid Quota Set[%d], changing to default[%d]\n",
				cfg->max_file_size_quota, IPACM_DEF_LOG_FILE_SIZE_QUOTA);
		cfg->max_file_size_quota = IPACM_DEF_LOG_FILE_SIZE_QUOTA;
	}

	memset(ipacm_log_file, '\0', sizeof(ipacm_log_file));
	strlcpy(ipacm_log_file, IPACM_LOG_COLLECTION_FILE, (sizeof(ipacm_log_file) - 1));
	ipacm_log_dir = dirname(ipacm_log_file);

	/* Read the available partition size */
	if (statvfs(ipacm_log_dir, &stat) != 0) {
		IPACM_LOG(IPACM_LOG_ERR, "Failed to get available partition size\n");
		max_file_size = 0;
	}
	else
	{

		if (stat.f_frsize != 0 && (stat.f_bavail > (INT64_MAX / stat.f_frsize)))
			available_partition_size_bytes = INT64_MAX;
		else
			available_partition_size_bytes = (int64_t)(stat.f_bavail * stat.f_frsize);

		quota_allowed_size_bytes = (int64_t)((double)available_partition_size_bytes *
                                     ((double)cfg->max_file_size_quota / 100.0));

		IPACM_LOG(IPACM_LOG_DEBUG, "APS[%lld Bytes], Configuring file size to min of max_filesz[%lld Bytes] & quota_allowed_size[%lld Bytes] \n",
				available_partition_size_bytes, cfg->max_file_size, quota_allowed_size_bytes);

		max_file_size = std::min({cfg->max_file_size, quota_allowed_size_bytes});
	}
	IPACM_LOG(IPACM_LOG_DEBUG, "max_file_size %lld\n", max_file_size);

	if(cfg->ipacm_log_level >= IPACM_LOG_DISABLED && cfg->ipacm_log_level < IPACM_LOG_LVL_MAX)
	{
		IPACM_LOG(IPACM_LOG_INFO, "ipacm log level Set to %d\n", cfg->ipacm_log_level);
		ipacm_log_level = cfg->ipacm_log_level;
	}
	else {
		IPACM_LOG(IPACM_LOG_ERR, "Invalid log level provided:%d, Setting default log level\n", cfg->ipacm_log_level);
		ipacm_log_level = IPACM_DEF_LOG_LEVEL;
	}

	if(cfg->ipacm_syslog_level >= IPACM_SYSLOG_DISABLED && cfg->ipacm_syslog_level < IPACM_SYSLOG_LVL_MAX)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "ipacm syslog level Set to %d\n", cfg->ipacm_syslog_level);
		ipacm_syslog_level = cfg->ipacm_syslog_level;
	}
	else{
		IPACM_LOG(IPACM_LOG_ERR, "Invalid Syslog level provided:%d, Setting default log level\n", cfg->ipacm_syslog_level);
		ipacm_syslog_level = IPACM_DEF_SYSLOG_LEVEL;
 	}

	log_init();

	/* Construct IPACM Iface table */
	ipa_num_ipa_interfaces = cfg->iface_config.num_iface_entries;
	/* Reserve iface index for ETH WAN VLAN iface in the end of table */
	eth_wan_iface_table_idx = ipa_num_ipa_interfaces;
	ipa_num_ipa_interfaces++;
	if (iface_table != NULL)
	{
		free(iface_table);
		iface_table = NULL;
		IPACM_LOG(IPACM_LOG_DEBUG, "RESET IPACM_Config::iface_table\n");
	}
	iface_table = (ipa_ifi_dev_name_t *)calloc(ipa_num_ipa_interfaces,
					sizeof(ipa_ifi_dev_name_t));
	if(iface_table == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to allocate iface_table memory.\n");
		ret = IPACM_FAILURE;
		goto fail;
	}

	for (i = 0; i < cfg->iface_config.num_iface_entries; i++)
	{
		strlcpy(iface_table[i].iface_name, cfg->iface_config.iface_entries[i].iface_name, sizeof(iface_table[i].iface_name));
		if (iface_table[i].virtualIface = cfg->iface_config.iface_entries[i].virtualIface) {
			strlcpy(iface_table[i].physDevName, cfg->iface_config.iface_entries[i].physDevName, sizeof(iface_table[i].physDevName));
		}
		iface_table[i].if_cat = cfg->iface_config.iface_entries[i].if_cat;
		iface_table[i].if_mode = cfg->iface_config.iface_entries[i].if_mode;
		iface_table[i].wlan_mode = cfg->iface_config.iface_entries[i].wlan_mode;
		IPACM_LOG(IPACM_LOG_DEBUG, "IPACM_Config::iface_table[%d] = %s, phy= %s, cat=%d, mode=%d wlan-mode=%d \n",
			i, iface_table[i].iface_name, iface_table[i].physDevName,
			iface_table[i].if_cat, iface_table[i].if_mode, iface_table[i].wlan_mode);
		/* copy bridge interface name to ipacmcfg */
		if( iface_table[i].if_cat == VIRTUAL_IF)
		{
			strlcpy(ipa_virtual_iface_name, iface_table[i].iface_name, sizeof(ipa_virtual_iface_name));
			IPACM_LOG(IPACM_LOG_DEBUG, "ipa_virtual_iface_name(%s) \n", ipa_virtual_iface_name);
		}
	}
	if(eth_wan_iface_table_idx >= 0)
	{
		iface_table[eth_wan_iface_table_idx].if_cat = WAN_IF;
		iface_table[eth_wan_iface_table_idx].if_mode = ROUTER;
		strlcpy(iface_table[eth_wan_iface_table_idx].physDevName,
			ETH_INTF, sizeof(iface_table[eth_wan_iface_table_idx].iface_name));
	}

	/* Construct IPACM ALG table */
	ipa_num_alg_ports = cfg->alg_config.num_alg_entries;
	if (alg_table != NULL)
	{
		free(alg_table);
		alg_table = NULL;
		IPACM_LOG(IPACM_LOG_DEBUG, "RESET IPACM_Config::alg_table \n");
	}
	alg_table = (ipacm_alg *)calloc(ipa_num_alg_ports,
				sizeof(ipacm_alg));
	if(alg_table == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to allocate alg_table memory.\n");
		ret = IPACM_FAILURE;
		free(iface_table);
		goto fail;;
	}
	for (i = 0; i < cfg->alg_config.num_alg_entries; i++)
	{
		alg_table[i].protocol = cfg->alg_config.alg_entries[i].protocol;
		alg_table[i].port = cfg->alg_config.alg_entries[i].port;
		IPACM_LOG(IPACM_LOG_DEBUG, "IPACM_Config::ipacm_alg[%d] = %d, port=%d\n", i, alg_table[i].protocol, alg_table[i].port);
	}

	ipa_nat_max_entries = cfg->nat_max_entries;
	IPACM_LOG(IPACM_LOG_INFO, "Nat Maximum Entries %d\n", ipa_nat_max_entries);

	ipa_nat_memtype =
		(cfg->nat_table_memtype) ?
		cfg->nat_table_memtype   : DEFAULT_NAT_MEMTYPE;
	IPACM_LOG(IPACM_LOG_INFO, "Nat Mem Type %s\n", ipa_nat_memtype);

	if (cfg->ipv6ct_enable > 0)
	{
		ipa_ipv6ct_max_entries = (cfg->ipv6ct_max_entries > 0) ? cfg->ipv6ct_max_entries : DEFAULT_IPV6CT_MAX_ENTRIES;
		IPACM_LOG(IPACM_LOG_DEBUG, "IPv6CT Maximum Entries %d\n", ipa_ipv6ct_max_entries);

		ipa_ct_memtype =
			(cfg->ct_table_memtype) ?
			cfg->ct_table_memtype   : DEFAULT_CT_MEMTYPE;
		IPACM_LOG(IPACM_LOG_DEBUG, "Ct Mem Type %s\n", ipa_ct_memtype);
	}
	else
	{
#ifdef FEATURE_IPV6_NAT
		if(cfg->ipv6_nat_enable)
		{
			ipa_ipv6ct_max_entries = (cfg->ipv6ct_max_entries > 0) ? cfg->ipv6ct_max_entries : DEFAULT_IPV6CT_MAX_ENTRIES;
			IPACM_LOG(IPACM_LOG_INFO, "IPv6CT enabled due to ipv6nat\n");
		}
		else
#endif
		{
			ipa_ipv6ct_max_entries = 0;
			IPACM_LOG(IPACM_LOG_INFO, "IPv6CT is disabled\n");
		}
	}

	/* Find ODU is either router mode or bridge mode*/
	ipacm_odu_enable = cfg->odu_enable;
	ipacm_odu_router_mode = cfg->router_mode_enable;
	ipacm_odu_embms_enable = cfg->odu_embms_enable;
	IPACM_LOG(IPACM_LOG_INFO, "ipacm_odu_enable %d\n", ipacm_odu_enable);
	IPACM_LOG(IPACM_LOG_INFO, "ipacm_odu_mode %d\n", ipacm_odu_router_mode);
	IPACM_LOG(IPACM_LOG_INFO, "ipacm_odu_embms_enable %d\n", ipacm_odu_embms_enable);

	ipacm_msgflt_enable = cfg->msgflt_enable;
	IPACM_LOG(IPACM_LOG_DEBUG, "ipacm_msgflt_feature_enable %d\n", ipacm_msgflt_enable);

#ifdef FEATURE_IPACM_PER_CLIENT_STATS
	if (!ipacm_lan_stats_enable_set)
	{
		/* Read the configuration only once. */
		ipacm_lan_stats_enable = cfg->lan_stats_enable;
		ipacm_lan_stats_enable_set = true;
		IPACM_LOG(IPACM_LOG_INFO, "ipacm_lan_stats_enable %d. \n", ipacm_lan_stats_enable);
	}
#ifdef IPA_HW_FNR_STATS
	if(ipacm_lan_stats_enable && (GetIPAVer(true) >= IPA_HW_v4_5)) {
		if (hw_fnr_stats_support == true) {
			IPACM_LOG(IPACM_LOG_ERR, "FnR counter allocated already, skip dup allocation\n");
			goto skip_fnr_alloc;
		}
		if (ipacm_alloc_fnr_counters(&fnr_counters))
		{
			IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate fnr counters. Try Realloc Again  In main()\n");
		} else {
			hw_fnr_stats_support = true;
			IPACM_LOG(IPACM_LOG_DEBUG, "Allocating fnr counters : Done (%d)\n",hw_fnr_stats_support);
		}
	}
skip_fnr_alloc:
#endif //IPA_HW_FNR_STATS
#endif
	ipv6_nat_enable = cfg->ipv6_nat_enable;
	ipacm_l2tp_enable = cfg->ipacm_l2tp_enable;
	ipacm_mpdn_enable = cfg->ipacm_mpdn_enable;
	ipacm_socksv5_enable = cfg->ipacm_socksv5_enable;
	ipacm_nad2_v6_enable = cfg->ipacm_nad2_v6_enable;

	ipacm_qos_enable = cfg->qos_mode;

#ifndef IPA_L2TP_TUNNEL_UDP
	if (ipacm_mpdn_enable == TRUE && ipacm_l2tp_enable != IPACM_L2TP_DISABLE)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Not support both VLAN_MPDN and L2TP are enable \n");
		close(m_fd);
		exit(0);
	}
#endif
	ipa_num_wlan_guest_ap = cfg->num_wlan_guest_ap;
	IPACM_LOG(IPACM_LOG_INFO, "ipa_num_wlan_guest_ap %d\n",ipa_num_wlan_guest_ap);

	/* Allocate more non-nat entries if the monitored iface dun have Tx/Rx properties */

	if(pthread_mutex_lock(&nat_iface_lock) != 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to lock the mutex\n");
		goto fail;
	}

	if (pNatIfaces != NULL)
	{
		free(pNatIfaces);
		pNatIfaces = NULL;
		IPACM_LOG(IPACM_LOG_DEBUG, "RESET IPACM_Config::pNatIfaces \n");
	}
	ipa_nat_iface_entries = 0;
	pNatIfaces = (NatIfaces *)calloc(IPA_MAX_NAT_IFACE, sizeof(NatIfaces));
	if (pNatIfaces == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "unable to allocate nat ifaces\n");
		pthread_mutex_unlock(&nat_iface_lock);
		ret = IPACM_FAILURE;
		free(iface_table);
		free(alg_table);
		goto fail;
	}
	pthread_mutex_unlock(&nat_iface_lock);

	/* clear lists */
#if defined(FEATURE_L2TP) || defined(FEATURE_VLAN_MPDN)
	m_vlan_iface.clear();
#ifdef FEATURE_L2TP
	m_l2tp_vlan_mapping.clear();
	l2tp_session_gw_info.clear();
	l2tp_client.clear();
#endif //#ifdef FEATURE_L2TP
#endif //defined(FEATURE_L2TP) || defined(FEATURE_VLAN_MPDN)

#ifdef FEATURE_VLAN_MPDN
	m_bridge_vlan_mapping.clear();
#endif

#if defined(FEATURE_SOCKSv5) && defined(IPA_SOCKV5_EVENT_MAX)
	socksv5_conn.clear();
	mux_id_mapping.clear();
#endif
	/* Construct the routing table ictol name in iface static member*/
	rt_tbl_default_v4.ip = IPA_IP_v4;
	strlcpy(rt_tbl_default_v4.name, V4_DEFAULT_ROUTE_TABLE_NAME, sizeof(rt_tbl_default_v4.name));

	rt_tbl_lan_v4.ip = IPA_IP_v4;
	strlcpy(rt_tbl_lan_v4.name, V4_LAN_ROUTE_TABLE_NAME, sizeof(rt_tbl_lan_v4.name));

	rt_tbl_wan_v4.ip = IPA_IP_v4;
	strlcpy(rt_tbl_wan_v4.name, V4_WAN_ROUTE_TABLE_NAME, sizeof(rt_tbl_wan_v4.name));

	rt_tbl_v6.ip = IPA_IP_v6;
	strlcpy(rt_tbl_v6.name, V6_COMMON_ROUTE_TABLE_NAME, sizeof(rt_tbl_v6.name));

	rt_tbl_wan_v6.ip = IPA_IP_v6;
	strlcpy(rt_tbl_wan_v6.name, V6_WAN_ROUTE_TABLE_NAME, sizeof(rt_tbl_wan_v6.name));

	rt_tbl_odu_v4.ip = IPA_IP_v4;
	strlcpy(rt_tbl_odu_v4.name, V4_ODU_ROUTE_TABLE_NAME, sizeof(rt_tbl_odu_v4.name));

	rt_tbl_odu_v6.ip = IPA_IP_v6;
	strlcpy(rt_tbl_odu_v6.name, V6_ODU_ROUTE_TABLE_NAME, sizeof(rt_tbl_odu_v6.name));

	rt_tbl_wan_dl.ip = IPA_IP_MAX;
	strlcpy(rt_tbl_wan_dl.name, WAN_DL_ROUTE_TABLE_NAME, sizeof(rt_tbl_wan_dl.name));

	/* Construct IPACM ipa_client map to rm_resource table */
	ipa_client_rm_map_tbl[IPA_CLIENT_WLAN1_PROD]= IPA_RM_RESOURCE_WLAN_PROD;
	ipa_client_rm_map_tbl[IPA_CLIENT_USB_PROD]= IPA_RM_RESOURCE_USB_PROD;
	ipa_client_rm_map_tbl[IPA_CLIENT_A5_WLAN_AMPDU_PROD]= IPA_RM_RESOURCE_HSIC_PROD;
	ipa_client_rm_map_tbl[IPA_CLIENT_A2_EMBEDDED_PROD]= IPA_RM_RESOURCE_Q6_PROD;
	ipa_client_rm_map_tbl[IPA_CLIENT_A2_TETHERED_PROD]= IPA_RM_RESOURCE_Q6_PROD;
	ipa_client_rm_map_tbl[IPA_CLIENT_APPS_LAN_WAN_PROD]= IPA_RM_RESOURCE_Q6_PROD;
	ipa_client_rm_map_tbl[IPA_CLIENT_WLAN1_CONS]= IPA_RM_RESOURCE_WLAN_CONS;
	ipa_client_rm_map_tbl[IPA_CLIENT_WLAN2_CONS]= IPA_RM_RESOURCE_WLAN_CONS;
	ipa_client_rm_map_tbl[IPA_CLIENT_WLAN3_CONS]= IPA_RM_RESOURCE_WLAN_CONS;
	ipa_client_rm_map_tbl[IPA_CLIENT_WLAN4_CONS]= IPA_RM_RESOURCE_WLAN_CONS;
	ipa_client_rm_map_tbl[IPA_CLIENT_USB_CONS]= IPA_RM_RESOURCE_USB_CONS;
	ipa_client_rm_map_tbl[IPA_CLIENT_A2_EMBEDDED_CONS]= IPA_RM_RESOURCE_Q6_CONS;
	ipa_client_rm_map_tbl[IPA_CLIENT_A2_TETHERED_CONS]= IPA_RM_RESOURCE_Q6_CONS;
	ipa_client_rm_map_tbl[IPA_CLIENT_APPS_WAN_CONS]= IPA_RM_RESOURCE_Q6_CONS;
	ipa_client_rm_map_tbl[IPA_CLIENT_ODU_PROD]= IPA_RM_RESOURCE_ODU_ADAPT_PROD;
	ipa_client_rm_map_tbl[IPA_CLIENT_ODU_EMB_CONS]= IPA_RM_RESOURCE_ODU_ADAPT_CONS;
	ipa_client_rm_map_tbl[IPA_CLIENT_ODU_TETH_CONS]= IPA_RM_RESOURCE_ODU_ADAPT_CONS;
	ipa_client_rm_map_tbl[IPA_CLIENT_ETHERNET_PROD]= IPA_RM_RESOURCE_ETHERNET_PROD;
	ipa_client_rm_map_tbl[IPA_CLIENT_ETHERNET_CONS]= IPA_RM_RESOURCE_ETHERNET_CONS;

	/* Create the entries which IPACM wants to add dependencies on */
	ipa_rm_tbl[0].producer_rm1 = IPA_RM_RESOURCE_WLAN_PROD;
	ipa_rm_tbl[0].consumer_rm1 = IPA_RM_RESOURCE_Q6_CONS;
	ipa_rm_tbl[0].producer_rm2 = IPA_RM_RESOURCE_Q6_PROD;
	ipa_rm_tbl[0].consumer_rm2 = IPA_RM_RESOURCE_WLAN_CONS;

	ipa_rm_tbl[1].producer_rm1 = IPA_RM_RESOURCE_USB_PROD;
	ipa_rm_tbl[1].consumer_rm1 = IPA_RM_RESOURCE_Q6_CONS;
	ipa_rm_tbl[1].producer_rm2 = IPA_RM_RESOURCE_Q6_PROD;
	ipa_rm_tbl[1].consumer_rm2 = IPA_RM_RESOURCE_USB_CONS;

	ipa_rm_tbl[2].producer_rm1 = IPA_RM_RESOURCE_WLAN_PROD;
	ipa_rm_tbl[2].consumer_rm1 = IPA_RM_RESOURCE_USB_CONS;
	ipa_rm_tbl[2].producer_rm2 = IPA_RM_RESOURCE_USB_PROD;
	ipa_rm_tbl[2].consumer_rm2 = IPA_RM_RESOURCE_WLAN_CONS;

	ipa_rm_tbl[3].producer_rm1 = IPA_RM_RESOURCE_ODU_ADAPT_PROD;
	ipa_rm_tbl[3].consumer_rm1 = IPA_RM_RESOURCE_Q6_CONS;
	ipa_rm_tbl[3].producer_rm2 = IPA_RM_RESOURCE_Q6_PROD;
	ipa_rm_tbl[3].consumer_rm2 = IPA_RM_RESOURCE_ODU_ADAPT_CONS;

	ipa_rm_tbl[4].producer_rm1 = IPA_RM_RESOURCE_WLAN_PROD;
	ipa_rm_tbl[4].consumer_rm1 = IPA_RM_RESOURCE_ODU_ADAPT_CONS;
	ipa_rm_tbl[4].producer_rm2 = IPA_RM_RESOURCE_ODU_ADAPT_PROD;
	ipa_rm_tbl[4].consumer_rm2 = IPA_RM_RESOURCE_WLAN_CONS;

	ipa_rm_tbl[5].producer_rm1 = IPA_RM_RESOURCE_ODU_ADAPT_PROD;
	ipa_rm_tbl[5].consumer_rm1 = IPA_RM_RESOURCE_USB_CONS;
	ipa_rm_tbl[5].producer_rm2 = IPA_RM_RESOURCE_USB_PROD;
	ipa_rm_tbl[5].consumer_rm2 = IPA_RM_RESOURCE_ODU_ADAPT_CONS;

	ipa_rm_tbl[6].producer_rm1 = IPA_RM_RESOURCE_ETHERNET_PROD;
	ipa_rm_tbl[6].consumer_rm1 = IPA_RM_RESOURCE_Q6_CONS;
	ipa_rm_tbl[6].producer_rm2 = IPA_RM_RESOURCE_Q6_PROD;
	ipa_rm_tbl[6].consumer_rm2 = IPA_RM_RESOURCE_ETHERNET_CONS;

	ipa_rm_tbl[7].producer_rm1 = IPA_RM_RESOURCE_ETHERNET_PROD;
	ipa_rm_tbl[7].consumer_rm1 = IPA_RM_RESOURCE_USB_CONS;
	ipa_rm_tbl[7].producer_rm2 = IPA_RM_RESOURCE_USB_PROD;
	ipa_rm_tbl[7].consumer_rm2 = IPA_RM_RESOURCE_ETHERNET_CONS;

	ipa_rm_tbl[8].producer_rm1 = IPA_RM_RESOURCE_WLAN_PROD;
	ipa_rm_tbl[8].consumer_rm1 = IPA_RM_RESOURCE_ETHERNET_CONS;
	ipa_rm_tbl[8].producer_rm2 = IPA_RM_RESOURCE_ETHERNET_PROD;
	ipa_rm_tbl[8].consumer_rm2 = IPA_RM_RESOURCE_WLAN_CONS;
	ipa_max_valid_rm_entry = 9; /* max is IPA_MAX_RM_ENTRY (9)*/

	IPACM_LOG(IPACM_LOG_DEBUG, " depend MAP-0 rm index %d to rm index: %d \n", IPA_RM_RESOURCE_WLAN_PROD, IPA_RM_RESOURCE_Q6_CONS);
	IPACM_LOG(IPACM_LOG_DEBUG, " depend MAP-1 rm index %d to rm index: %d \n", IPA_RM_RESOURCE_USB_PROD, IPA_RM_RESOURCE_Q6_CONS);
	IPACM_LOG(IPACM_LOG_DEBUG, " depend MAP-2 rm index %d to rm index: %d \n", IPA_RM_RESOURCE_WLAN_PROD, IPA_RM_RESOURCE_USB_CONS);
	IPACM_LOG(IPACM_LOG_DEBUG, " depend MAP-3 rm index %d to rm index: %d \n", IPA_RM_RESOURCE_ODU_ADAPT_PROD, IPA_RM_RESOURCE_Q6_CONS);
	IPACM_LOG(IPACM_LOG_DEBUG, " depend MAP-4 rm index %d to rm index: %d \n", IPA_RM_RESOURCE_WLAN_PROD, IPA_RM_RESOURCE_ODU_ADAPT_CONS);
	IPACM_LOG(IPACM_LOG_DEBUG, " depend MAP-5 rm index %d to rm index: %d \n", IPA_RM_RESOURCE_ODU_ADAPT_PROD, IPA_RM_RESOURCE_USB_CONS);
	IPACM_LOG(IPACM_LOG_DEBUG, " depend MAP-6 rm index %d to rm index: %d \n", IPA_RM_RESOURCE_ETHERNET_PROD, IPA_RM_RESOURCE_Q6_CONS);
	IPACM_LOG(IPACM_LOG_DEBUG, " depend MAP-7 rm index %d to rm index: %d \n", IPA_RM_RESOURCE_ETHERNET_PROD, IPA_RM_RESOURCE_USB_CONS);
	IPACM_LOG(IPACM_LOG_DEBUG, " depend MAP-8 rm index %d to rm index: %d \n", IPA_RM_RESOURCE_WLAN_PROD, IPA_RM_RESOURCE_ETHERNET_CONS);


fail:
	if (cfg != NULL)
	{
		free(cfg);
		cfg = NULL;
	}
	close(m_fd);
	return ret;
}

IPACM_Config* IPACM_Config::GetInstance()
{
	int res = IPACM_SUCCESS;

	if (pInstance == NULL)
	{
		pInstance = new IPACM_Config();

		res = pInstance->Init();
		if (res != IPACM_SUCCESS)
		{
			delete pInstance;
			IPACM_LOG(IPACM_LOG_ERR, "unable to initialize config instance\n");
			return NULL;
		}
	}

	return pInstance;
}

int IPACM_Config::GetAlgPorts(int nPorts, ipacm_alg *pAlgPorts)
{
	if (nPorts <= 0 || pAlgPorts == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Invalid input\n");
		return -1;
	}

	for (int cnt = 0; cnt < nPorts; cnt++)
	{
		pAlgPorts[cnt].protocol = alg_table[cnt].protocol;
		pAlgPorts[cnt].port = alg_table[cnt].port;
	}

	return 0;
}

int IPACM_Config::GetNatIfaces(int nIfaces, NatIfaces *pIfaces)
{

	if (nIfaces <= 0 || pIfaces == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Invalid input\n");
		return -1;
	}

	if(pthread_mutex_lock(&nat_iface_lock) != 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to lock the mutex\n");
		return -1;
	}

	for (int cnt=0; cnt<nIfaces; cnt++)
	{
		memcpy(pIfaces[cnt].iface_name,
					 pNatIfaces[cnt].iface_name,
					 sizeof(pIfaces[cnt].iface_name));
	}

	pthread_mutex_unlock(&nat_iface_lock);
	return 0;
}


int IPACM_Config::AddNatIfaces(char *dev_name)
{
	int i;

	if(pthread_mutex_lock(&nat_iface_lock) != 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to lock the mutex\n");
		return 0;
	}
	/* Check if this iface already in NAT-iface*/
	for(i = 0; i < ipa_nat_iface_entries; i++)
	{
		if(strncmp(dev_name, pNatIfaces[i].iface_name, sizeof(pNatIfaces[i].iface_name)) == 0)
		{
			IPACM_LOG(IPACM_LOG_DEBUG,"Interface (%s) is add to nat iface already\n", dev_name);
			pthread_mutex_unlock(&nat_iface_lock);
			return 0;
		}
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "Add iface %s to NAT-ifaces, origin it has %d nat ifaces\n",
					          dev_name, ipa_nat_iface_entries);

	if (ipa_nat_iface_entries < IPA_MAX_NAT_IFACE)
	{
		strlcpy(pNatIfaces[ipa_nat_iface_entries].iface_name,dev_name,
				IPA_IFACE_NAME_LEN);
		IPACM_LOG(IPACM_LOG_DEBUG, "Added Nat Iface: %s\n",
			pNatIfaces[ipa_nat_iface_entries].iface_name);
		ipa_nat_iface_entries++;
		IPACM_LOG(IPACM_LOG_DEBUG, "Update nat-ifaces number: %d\n",
			ipa_nat_iface_entries);
	}

	pthread_mutex_unlock(&nat_iface_lock);
	return 0;
}

int IPACM_Config::DelNatIfaces(char *dev_name)
{
	int i = 0;

	if(pthread_mutex_lock(&nat_iface_lock) != 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to lock the mutex\n");
		return 0;
	}
	IPACM_LOG(IPACM_LOG_DEBUG, "Del iface %s from NAT-ifaces, origin it has %d nat ifaces\n",
					 dev_name, ipa_nat_iface_entries);

	for (i = 0; i < ipa_nat_iface_entries; i++)
	{
		if (strcmp(dev_name, pNatIfaces[i].iface_name) == 0)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Find Nat IfaceName: %s ,previous nat-ifaces number: %d\n",
							 pNatIfaces[i].iface_name, ipa_nat_iface_entries);

			/* Reset the matched entry */
			memset(pNatIfaces[i].iface_name, 0, IPA_IFACE_NAME_LEN);

			for (; i < ipa_nat_iface_entries - 1; i++)
			{
				memcpy(pNatIfaces[i].iface_name,
							 pNatIfaces[i + 1].iface_name, IPA_IFACE_NAME_LEN);

				/* Reset the copied entry */
				memset(pNatIfaces[i + 1].iface_name, 0, IPA_IFACE_NAME_LEN);
			}
			ipa_nat_iface_entries--;
			IPACM_LOG(IPACM_LOG_DEBUG, "Update nat-ifaces number: %d\n", ipa_nat_iface_entries);
			pthread_mutex_unlock(&nat_iface_lock);
			return 0;
		}
	}

	IPACM_LOG(IPACM_LOG_WARN, "Can't find Nat IfaceName: %s with total nat-ifaces number: %d\n",
					    dev_name, ipa_nat_iface_entries);
	pthread_mutex_unlock(&nat_iface_lock);
	return 0;
}

/* for IPACM resource manager dependency usage
   add either Tx or Rx ipa_rm_resource_name and
   also indicate that endpoint property if valid */
void IPACM_Config::AddRmDepend(ipa_rm_resource_name rm1,bool rx_bypass_ipa)
{
	int retval = 0;
	struct ipa_ioc_rm_dependency dep;

	IPACM_LOG(IPACM_LOG_DEBUG, " Got rm add-depend index : %d \n", rm1);
	/* ipa_rm_a2_check: IPA_RM_RESOURCE_Q6_CONS*/
	if(rm1 == IPA_RM_RESOURCE_Q6_CONS)
	{
		ipa_rm_a2_check+=1;
		IPACM_LOG(IPACM_LOG_DEBUG, "got %d times default RT routing from A2 \n", ipa_rm_a2_check);
	}

	for(int i=0;i<ipa_max_valid_rm_entry;i++)
	{
		if(rm1 == ipa_rm_tbl[i].producer_rm1)
		{
			ipa_rm_tbl[i].producer1_up = true;
			/* entry1's producer actually dun have registered Rx-property */
			ipa_rm_tbl[i].rx_bypass_ipa = rx_bypass_ipa;
			IPACM_LOG(IPACM_LOG_DEBUG, "Matched RM_table entry: %d's producer_rm1 with non_rx_prop: %d \n", i,ipa_rm_tbl[i].rx_bypass_ipa);

			if(ipa_rm_tbl[i].consumer1_up == true && ipa_rm_tbl[i].rm_set == false)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "SETUP RM_table entry %d's bi-direction dependency  \n", i);
				/* add bi-directional dependency*/
				if(ipa_rm_tbl[i].rx_bypass_ipa)
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "Skip ADD entry %d's dependency between WLAN-Pro: %d, Con: %d \n", i, ipa_rm_tbl[i].producer_rm1,ipa_rm_tbl[i].consumer_rm1);
				}
				else
				{
					memset(&dep, 0, sizeof(dep));
					dep.resource_name = ipa_rm_tbl[i].producer_rm1;
					dep.depends_on_name = ipa_rm_tbl[i].consumer_rm1;
					retval = ioctl(m_fd, IPA_IOC_RM_ADD_DEPENDENCY, &dep);
					IPACM_LOG(IPACM_LOG_DEBUG, "ADD entry %d's dependency between Pro: %d, Con: %d \n", i,dep.resource_name,dep.depends_on_name);
					if (retval)
					{
						IPACM_LOG(IPACM_LOG_ERR, "Failed adding dependecny for RM_table entry %d's bi-direction dependency (error:%d) \n", i,retval);
					}
				}
				memset(&dep, 0, sizeof(dep));
				dep.resource_name = ipa_rm_tbl[i].producer_rm2;
				dep.depends_on_name = ipa_rm_tbl[i].consumer_rm2;
				retval = ioctl(m_fd, IPA_IOC_RM_ADD_DEPENDENCY, &dep);
				IPACM_LOG(IPACM_LOG_DEBUG, "ADD entry %d's dependency between Pro: %d, Con: %d \n", i,dep.resource_name,dep.depends_on_name);
				if (retval)
				{
					IPACM_LOG(IPACM_LOG_ERR, "Failed adding dependecny for RM_table entry %d's bi-direction dependency (error:%d)  \n", i,retval);
				}
				ipa_rm_tbl[i].rm_set = true;
			}
			else
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Not SETUP RM_table entry %d: prod_up:%d, cons_up:%d, rm_set: %d \n", i,ipa_rm_tbl[i].producer1_up, ipa_rm_tbl[i].consumer1_up, ipa_rm_tbl[i].rm_set);
			}
		}

		if(rm1 == ipa_rm_tbl[i].consumer_rm1)
		{
			ipa_rm_tbl[i].consumer1_up = true;
			IPACM_LOG(IPACM_LOG_DEBUG, "Matched RM_table entry: %d's consumer_rm1 \n", i);

			if(ipa_rm_tbl[i].producer1_up == true && ipa_rm_tbl[i].rm_set == false)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "SETUP RM_table entry %d's bi-direction dependency  \n", i);
				/* add bi-directional dependency*/
				if(ipa_rm_tbl[i].rx_bypass_ipa)
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "Skip ADD entry %d's dependency between WLAN-Pro: %d, Con: %d \n", i, ipa_rm_tbl[i].producer_rm1,ipa_rm_tbl[i].consumer_rm1);
				}
				else
				{
					memset(&dep, 0, sizeof(dep));
					dep.resource_name = ipa_rm_tbl[i].producer_rm1;
					dep.depends_on_name = ipa_rm_tbl[i].consumer_rm1;
					retval = ioctl(m_fd, IPA_IOC_RM_ADD_DEPENDENCY, &dep);
					IPACM_LOG(IPACM_LOG_DEBUG, "ADD entry %d's dependency between Pro: %d, Con: %d \n", i,dep.resource_name,dep.depends_on_name);
					if (retval)
					{
						IPACM_LOG(IPACM_LOG_ERR, "Failed adding dependecny for RM_table entry %d's bi-direction dependency (error:%d)  \n", i,retval);
					}
				}

				memset(&dep, 0, sizeof(dep));
				dep.resource_name = ipa_rm_tbl[i].producer_rm2;
				dep.depends_on_name = ipa_rm_tbl[i].consumer_rm2;
				retval = ioctl(m_fd, IPA_IOC_RM_ADD_DEPENDENCY, &dep);
				IPACM_LOG(IPACM_LOG_DEBUG, "ADD entry %d's dependency between Pro: %d, Con: %d \n", i,dep.resource_name,dep.depends_on_name);
				if (retval)
				{
					IPACM_LOG(IPACM_LOG_ERR, "Failed adding dependecny for RM_table entry %d's bi-direction dependency (error:%d)  \n", i,retval);
				}
				ipa_rm_tbl[i].rm_set = true;
			}
			else
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Not SETUP RM_table entry %d: prod_up:%d, cons_up:%d, rm_set: %d \n", i,ipa_rm_tbl[i].producer1_up, ipa_rm_tbl[i].consumer1_up, ipa_rm_tbl[i].rm_set);
			}
	   }
   }
   return ;
}

/* for IPACM resource manager dependency usage
   delete either Tx or Rx ipa_rm_resource_name */

void IPACM_Config::DelRmDepend(ipa_rm_resource_name rm1)
{
	int retval = 0;
	struct ipa_ioc_rm_dependency dep;

	IPACM_LOG(IPACM_LOG_DEBUG, " Got rm del-depend index : %d \n", rm1);
	/* ipa_rm_a2_check: IPA_RM_RESOURCE_Q6_CONS*/
	if(rm1 == IPA_RM_RESOURCE_Q6_CONS)
	{
		ipa_rm_a2_check-=1;
		IPACM_LOG(IPACM_LOG_DEBUG, "Left %d times default RT routing from A2 \n", ipa_rm_a2_check);
	}

	for(int i=0;i<ipa_max_valid_rm_entry;i++)
	{

		if(rm1 == ipa_rm_tbl[i].producer_rm1)
		{
			if(ipa_rm_tbl[i].rm_set == true)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Matched RM_table entry: %d's producer_rm1 and dependency is up \n", i);
				ipa_rm_tbl[i].rm_set = false;

				/* delete bi-directional dependency*/
				if(ipa_rm_tbl[i].rx_bypass_ipa)
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "Skip DEL entry %d's dependency between WLAN-Pro: %d, Con: %d \n", i, ipa_rm_tbl[i].producer_rm1,ipa_rm_tbl[i].consumer_rm1);
				}
				else
				{
					memset(&dep, 0, sizeof(dep));
					dep.resource_name = ipa_rm_tbl[i].producer_rm1;
					dep.depends_on_name = ipa_rm_tbl[i].consumer_rm1;
					retval = ioctl(m_fd, IPA_IOC_RM_DEL_DEPENDENCY, &dep);
					IPACM_LOG(IPACM_LOG_DEBUG, "Delete entry %d's dependency between Pro: %d, Con: %d \n", i,dep.resource_name,dep.depends_on_name);
					if (retval)
					{
						IPACM_LOG(IPACM_LOG_ERR, "Failed deleting dependecny for RM_table entry %d's bi-direction dependency (error:%d) \n", i,retval);
					}
				}
				memset(&dep, 0, sizeof(dep));
				dep.resource_name = ipa_rm_tbl[i].producer_rm2;
				dep.depends_on_name = ipa_rm_tbl[i].consumer_rm2;
				retval = ioctl(m_fd, IPA_IOC_RM_DEL_DEPENDENCY, &dep);
				IPACM_LOG(IPACM_LOG_DEBUG, "Delete entry %d's dependency between Pro: %d, Con: %d \n", i,dep.resource_name,dep.depends_on_name);
				if (retval)
				{
					IPACM_LOG(IPACM_LOG_ERR, "Failed deleting dependecny for RM_table entry %d's bi-direction dependency (error:%d) \n", i,retval);
				}
			}
			ipa_rm_tbl[i].producer1_up = false;
			ipa_rm_tbl[i].rx_bypass_ipa = false;
		}
		if(rm1 == ipa_rm_tbl[i].consumer_rm1)
		{
			/* ipa_rm_a2_check: IPA_RM_RESOURCE_!6_CONS*/
			if(ipa_rm_tbl[i].consumer_rm1 == IPA_RM_RESOURCE_Q6_CONS && ipa_rm_a2_check == 1)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, " still have %d default RT routing from A2 \n", ipa_rm_a2_check);
				continue;
			}

			if(ipa_rm_tbl[i].rm_set == true)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Matched RM_table entry: %d's consumer_rm1 and dependency is up \n", i);
				ipa_rm_tbl[i].rm_set = false;
				/* delete bi-directional dependency*/
				if(ipa_rm_tbl[i].rx_bypass_ipa)
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "Skip DEL entry %d's dependency between WLAN-Pro: %d, Con: %d \n", i, ipa_rm_tbl[i].producer_rm1,ipa_rm_tbl[i].consumer_rm1);
				}
				else
				{
					memset(&dep, 0, sizeof(dep));
					dep.resource_name = ipa_rm_tbl[i].producer_rm1;
					dep.depends_on_name = ipa_rm_tbl[i].consumer_rm1;
					retval = ioctl(m_fd, IPA_IOC_RM_DEL_DEPENDENCY, &dep);
					IPACM_LOG(IPACM_LOG_DEBUG, "Delete entry %d's dependency between Pro: %d, Con: %d \n", i,dep.resource_name,dep.depends_on_name);
					if (retval)
					{
						IPACM_LOG(IPACM_LOG_ERR, "Failed deleting dependecny for RM_table entry %d's bi-direction dependency (error:%d) \n", i,retval);
					}
				}

				memset(&dep, 0, sizeof(dep));
				dep.resource_name = ipa_rm_tbl[i].producer_rm2;
				dep.depends_on_name = ipa_rm_tbl[i].consumer_rm2;
				retval = ioctl(m_fd, IPA_IOC_RM_DEL_DEPENDENCY, &dep);
				IPACM_LOG(IPACM_LOG_DEBUG, "Delete entry %d's dependency between Pro: %d, Con: %d \n", i,dep.resource_name,dep.depends_on_name);
				if (retval)
				{
					IPACM_LOG(IPACM_LOG_ERR, "Failed deleting dependecny for RM_table entry %d's bi-direction dependency (error:%d) \n", i,retval);
				}
			}
			ipa_rm_tbl[i].consumer1_up = false;
		}
	}
	return ;
}

int IPACM_Config::SetExtProp(ipa_ioc_query_intf_ext_props *prop)
{
	int i, num;

	if(prop == NULL || prop->num_ext_props <= 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "There is no extended property!\n");
		return IPACM_FAILURE;
	}

	num = prop->num_ext_props;
	ext_prop_v4.num_v4_xlat_props = 0;
	for(i=0; i<num; i++)
	{
		if(prop->ext[i].ip == IPA_IP_v4)
		{
			if(ext_prop_v4.num_ext_props >= MAX_NUM_EXT_PROPS)
			{
				IPACM_LOG(IPACM_LOG_ERR, "IPv4 extended property table is full!\n");
				continue;
			}
			memcpy(&ext_prop_v4.prop[ext_prop_v4.num_ext_props], &prop->ext[i], sizeof(struct ipa_ioc_ext_intf_prop));
			ext_prop_v4.num_ext_props++;
			if (prop->ext[i].is_xlat_rule)
				ext_prop_v4.num_v4_xlat_props++;
		}
		else if(prop->ext[i].ip == IPA_IP_v6)
		{
			if(ext_prop_v6.num_ext_props >= MAX_NUM_EXT_PROPS)
			{
				IPACM_LOG(IPACM_LOG_ERR, "IPv6 extended property table is full!\n");
				continue;
			}
			memcpy(&ext_prop_v6.prop[ext_prop_v6.num_ext_props], &prop->ext[i], sizeof(struct ipa_ioc_ext_intf_prop));
			ext_prop_v6.num_ext_props++;
		}
		else
		{
			IPACM_LOG(IPACM_LOG_ERR, "The IP type is not expected!\n");
			return IPACM_FAILURE;
		}
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "Set extended property succeeded.\n");

	return IPACM_SUCCESS;
}

ipacm_ext_prop* IPACM_Config::GetExtProp(ipa_ip_type ip_type)
{
	if(ip_type == IPA_IP_v4)
		return &ext_prop_v4;
	else if(ip_type == IPA_IP_v6)
		return &ext_prop_v6;
	else
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to get extended property: the IP version is neither IPv4 nor IPv6!\n");
		return NULL;
	}
}

int IPACM_Config::DelExtProp(ipa_ip_type ip_type)
{
	if(ip_type != IPA_IP_v6)
	{
		memset(&ext_prop_v4, 0, sizeof(ext_prop_v4));
	}

	if(ip_type != IPA_IP_v4)
	{
		memset(&ext_prop_v6, 0, sizeof(ext_prop_v6));
	}

	return IPACM_SUCCESS;
}

const char* IPACM_Config::getEventName(ipa_cm_event_id event_id)
{
	if(event_id >= sizeof(ipacm_event_name)/sizeof(ipacm_event_name[0]))
	{
		IPACM_LOG(IPACM_LOG_ERR, "Event name array is not consistent with event array!\n");
		return NULL;
	}

	return ipacm_event_name[event_id];
}

enum ipa_hw_type IPACM_Config::GetIPAVer(bool get)
{
	int ret, fd;

	if(ver != IPA_HW_None)
		return ver;

	fd = open(DEVICE_NAME, O_RDWR);

	if (fd < 0) {
		IPACM_LOG(IPACM_LOG_ERR, "fnr: Failed to open /dev/ipa\n");
		return IPA_HW_None;
	}
	ret = ioctl(fd, IPA_IOC_GET_HW_VERSION, &ver);
	if(ret != 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to get IPA version with error %d.\n", ret);
		ver = IPA_HW_None;
		close(fd);
		return IPA_HW_None;
	}
	IPACM_LOG(IPACM_LOG_DEBUG, "IPA version is %d.\n", ver);
	close(fd);
	return ver;
}

int IPACM_Config::ResetClkVote(void)
{
	int ret = -1;

	if ( m_fd > 0 )
	{
		ret = ioctl(m_fd, IPA_IOC_APP_CLOCK_VOTE, IPA_APP_CLK_RESET_VOTE);

		if ( ret )
		{
			IPACM_LOG(IPACM_LOG_ERR, "APP_CLOCK_VOTE ioctl failure %d on IPA fd %d\n",
					 ret, m_fd);
		}
	}

	return ret;
}

#ifdef FEATURE_VLAN_MPDN
void IPACM_Config::add_bridge_vlan_mapping(ipa_bridge_vlan_mapping_info *data)
{
	list<bridge_vlan_mapping_info>::iterator it_mapping;
	bridge_vlan_mapping_info new_mapping;
	ipacm_bridge *bridge = NULL;
	ipacm_event_eth_bridge *evt_data_eth_bridge = NULL;
	ipacm_cmd_q_data eth_bridge_evt = {};
	bool bridge_dummy_vid_mapping = false, is_found = false;

	char iface_name[IPA_IFACE_NAME_LEN] = {0};
	int ret = IPACM_FAILURE;
	bool new_entry = false;
	std::list<std::array<char, IPA_RESOURCE_NAME_MAX>> iface_list;
#ifdef IPA_L2TP_TUNNEL_UDP
	list<l2tp_vlan_mapping_info>::iterator it_l2tp_mapping;
#endif

	if(pthread_mutex_lock(&vlan_l2tp_lock) != 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to lock the mutex\n");
		return;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "Trying to add bridge vlan mapping with status: %d for bridge: %s <-> vlan_id: %d\n", data->status, data->bridge_name, data->vlan_id);

	for(it_mapping = m_bridge_vlan_mapping.begin(); it_mapping != m_bridge_vlan_mapping.end(); it_mapping++)
	{
		if(it_mapping->bridge_if_index == data->master_if_index)
		{
			if(is_dummy_VID(data->vlan_id))
			{
				if((data->vlan_id != it_mapping->bridge_associated_VID) || !is_dummy_VID(it_mapping->bridge_associated_VID))
				{
					continue;
				}
			} else if(is_dummy_VID(it_mapping->bridge_associated_VID))
			{
				bridge_dummy_vid_mapping = true;
				continue;
			}

			if((data->status == 1) && (it_mapping->status != 1))
			{
				strlcpy(it_mapping->bridge_iface_name, data->bridge_name,
					sizeof(it_mapping->bridge_iface_name));
				it_mapping->bridge_ipv4 = data->bridge_ipv4;
				it_mapping->subnet_mask = data->subnet_mask;
				it_mapping->status = 1;
				IPACM_LOG(IPACM_LOG_DEBUG, "Bridge %s entry updated with vlan id %d IP: 0x%x subnet: 0x%x\n", it_mapping->bridge_iface_name, it_mapping->bridge_associated_VID, it_mapping->bridge_ipv4, it_mapping->subnet_mask);


				bridge = get_vlan_bridge(data->bridge_name);
				if(bridge)
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "bridge %s already added, update data\n",
						data->bridge_name);
					bridge->bridge_ipv4_addr = data->bridge_ipv4;
					bridge->bridge_netmask = data->subnet_mask;
				}
				goto bail;
			}

			if(it_mapping->bridge_associated_VID == data->vlan_id)
			{
				is_found = true;
				continue;
			}
		}
	}
	if(is_found)
	{
		IPACM_LOG(IPACM_LOG_ERR, "The bridge %s was added before with vlan id %d\n", data->bridge_name,	data->vlan_id);
		goto bail;
	}
	if (data->status == 1)
	{
		IPACM_LOG(IPACM_LOG_ERR, "No partial entry with vlan got added, Discarding the bridge data update\n");
		goto bail;
	}

	if(data->status == 0)
	{

		memset(&new_mapping, 0, sizeof(new_mapping));
		new_mapping.bridge_associated_VID = data->vlan_id;
		new_mapping.bridge_if_index = data->master_if_index;
		new_mapping.status = 0;

		ret = ipa_get_if_name(iface_name, data->master_if_index);
		if(ret == IPACM_SUCCESS)
		{
			strlcpy(new_mapping.bridge_iface_name, iface_name,
				sizeof(new_mapping.bridge_iface_name));
		}

		m_bridge_vlan_mapping.push_front(new_mapping);
		new_entry = true;
		pthread_mutex_unlock(&vlan_l2tp_lock);
		bridge = get_vlan_bridge(data->bridge_name);
		if(bridge &&(!is_dummy_VID(data->vlan_id) || check_l2tp_bridge_vlan_id(data->vlan_id)))
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "bridge %s already added, update data\n",
				data->bridge_name);
			bridge->associate_VID = data->vlan_id;
		}
		IPACM_LOG(IPACM_LOG_DEBUG, "added partial Entry with master interface index %d, VID %d\n", data->master_if_index, data->vlan_id);
		goto neigh_query;
	}

bail:
	pthread_mutex_unlock(&vlan_l2tp_lock);

	/* dummy mapping is already presents, so wlan AP on demand bridge mapping recieved
	before actual iface vlan bridge mapping, so we need to post the  IPA_ETH_BRIDGE_ADD_VLAN_ID
	event to install the lantolan rules between wlan AP to assosiate bridge vlan interface*/
	if(bridge_dummy_vid_mapping)
	{
#ifdef FEATURE_VLAN_MPDN
		get_ifaces_from_vid(data->vlan_id, iface_list);

		for (const auto& iface : iface_list)
		{
			evt_data_eth_bridge =
				(ipacm_event_eth_bridge *)calloc(1, sizeof(ipacm_event_eth_bridge));

			if (evt_data_eth_bridge == NULL)
			{
				IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate memory.\n");
				continue;
			}

			strlcpy(evt_data_eth_bridge->iface_name,
					iface.data(),
					sizeof(evt_data_eth_bridge->iface_name));

			evt_data_eth_bridge->VlanID = data->vlan_id;

			eth_bridge_evt.evt_data = (void *)evt_data_eth_bridge;
			eth_bridge_evt.event = IPA_ETH_BRIDGE_ADD_VLAN_ID;

			IPACM_LOG(IPACM_LOG_DEBUG, "Posting event %s %s\n",
					IPACM_Iface::ipacmcfg->getEventName(eth_bridge_evt.event),
					iface.data());
			IPACM_EvtDispatcher::PostEvt(&eth_bridge_evt);
		}

#endif
	}
neigh_query:
	if(new_entry)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "Querying the neighbors fo bridge %s\n",
				data->bridge_name);
		ipa_nl_query_newneigh(AF_INET, new_mapping.bridge_iface_name);
	}
	return;
}

void IPACM_Config::del_bridge_vlan_mapping(uint16_t *data, uint16_t *vlan_id)
{
	list<bridge_vlan_mapping_info>::iterator it_mapping;
	ipacm_bridge *bridge = NULL;
	int ret = IPACM_FAILURE;
	char iface_name[IPA_IFACE_NAME_LEN] = {0};

	IPACM_LOG(IPACM_LOG_DEBUG, "Deleting bridge vlan mapping with interface index %d\n",*data);

	if(pthread_mutex_lock(&vlan_l2tp_lock) != 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to lock the mutex\n");
		return;
	}

	if(m_bridge_vlan_mapping.empty()) {

		IPACM_LOG(IPACM_LOG_ERR, "Bridge vlan mapping list is empty\n");
                pthread_mutex_unlock(&vlan_l2tp_lock);
		return;
	}

	for(it_mapping = m_bridge_vlan_mapping.begin(); it_mapping != m_bridge_vlan_mapping.end(); it_mapping++)
	{
		if((*data == it_mapping->bridge_if_index))
		{
			if(vlan_id)
				if(it_mapping->bridge_associated_VID != *vlan_id)
					continue;
			IPACM_LOG(IPACM_LOG_DEBUG, "Found the bridge mapping (%s->%d)\n",
				it_mapping->bridge_iface_name,
				it_mapping->bridge_associated_VID);

			ret = ipa_get_if_name(iface_name, it_mapping->bridge_if_index);

			bridge = get_vlan_bridge(iface_name);
			if(bridge && vlan_id && !is_dummy_VID(*vlan_id))
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "bridge %s - remove vlan id\n",
					it_mapping->bridge_iface_name);
				bridge->associate_VID = 0;
			}
			m_bridge_vlan_mapping.erase(it_mapping);
			break;
		}
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "Bridge-vlan mapping entry deleted\n");
	pthread_mutex_unlock(&vlan_l2tp_lock);
	return;
}

int IPACM_Config::get_bridge_vlan_mapping(ipa_bridge_vlan_mapping_info *data, bool is_dummy)
{
	list<bridge_vlan_mapping_info>::iterator it_mapping;
	int ret = IPACM_FAILURE;

	if(pthread_mutex_lock(&vlan_l2tp_lock) != 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to lock the mutex\n");
		return IPACM_FAILURE;
	}

	for(it_mapping = m_bridge_vlan_mapping.begin(); it_mapping != m_bridge_vlan_mapping.end(); it_mapping++)
	{
		if(!is_dummy)
		{
			if(strncmp(data->bridge_name, it_mapping->bridge_iface_name, sizeof(data->bridge_name)) == 0)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Found the bridge mapping (%s->%d)\n",
					data->bridge_name,
					it_mapping->bridge_associated_VID);

				data->vlan_id = it_mapping->bridge_associated_VID;
				data->bridge_ipv4 = it_mapping->bridge_ipv4;
				data->subnet_mask = it_mapping->subnet_mask;
				data->lan2lan_sw = it_mapping->lan2lan_sw;
				data->master_if_index = it_mapping->bridge_if_index;
				ret = IPACM_SUCCESS;

				if(is_dummy_VID(it_mapping->bridge_associated_VID))
					continue;
				break;
			}
		}
		else
		{
			if(it_mapping->bridge_associated_VID == data->vlan_id)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Found the bridge mapping for dummy (%s->%d)\n", it_mapping->bridge_iface_name, data->vlan_id);
				strlcpy(data->bridge_name, it_mapping->bridge_iface_name, sizeof(data->bridge_name));
				data->bridge_ipv4 = it_mapping->bridge_ipv4;
				data->subnet_mask = it_mapping->subnet_mask;
				data->lan2lan_sw = it_mapping->lan2lan_sw;
				data->master_if_index = it_mapping->bridge_if_index;
				ret = IPACM_SUCCESS;
				break;
			}
		}
	}

	pthread_mutex_unlock(&vlan_l2tp_lock);
	if(ret)
		IPACM_LOG(IPACM_LOG_DEBUG, "Did Not Find the bridge<->vlan mapping for (%s)\n", data->bridge_name);
	return ret;
}

bool IPACM_Config::is_lan2lan_sw_path(uint16_t vlan_id)
{
	list<bridge_vlan_mapping_info>::iterator it_mapping;
	bool ret = false;

	/* always offload non-vlan lan2lan */
	if (vlan_id == 0)
		return false;

	if(pthread_mutex_lock(&vlan_l2tp_lock) != 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to lock the mutex\n");
		return ret;
	}

	for(it_mapping = m_bridge_vlan_mapping.begin(); it_mapping != m_bridge_vlan_mapping.end(); it_mapping++)
	{
		if(it_mapping->bridge_associated_VID == vlan_id && it_mapping->lan2lan_sw)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "lan2lan_sw is enabled for bridge %s, VID %u\n", it_mapping->bridge_iface_name, it_mapping->bridge_associated_VID);
			ret = true;
			break;
		}
	}

	pthread_mutex_unlock(&vlan_l2tp_lock);
	return ret;
}

uint16_t IPACM_Config::get_bridge_vlan_mapping_from_subnet(uint32_t ipv4_subnet, bool is_dummy)
{
	list<bridge_vlan_mapping_info>::iterator it_mapping;
	int ret = IPACM_FAILURE;
	uint16_t VlanID;

	if(pthread_mutex_lock(&vlan_l2tp_lock) != 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to lock the mutex\n");
		return IPACM_FAILURE;
	}

	for(it_mapping = m_bridge_vlan_mapping.begin(); it_mapping != m_bridge_vlan_mapping.end(); it_mapping++)
	{
		if(ipv4_subnet == (it_mapping->bridge_ipv4 & it_mapping->subnet_mask))
		{
			/* Do not handle cross combination of dummy and non dummy */
			if(!((!is_dummy && is_dummy_VID(it_mapping->bridge_associated_VID)) ||
					(is_dummy && !is_dummy_VID(it_mapping->bridge_associated_VID))))
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Found the bridge mapping for subnet 0x%X (vid = %d)\n",
					ipv4_subnet,
					it_mapping->bridge_associated_VID);
				VlanID = it_mapping->bridge_associated_VID;
				pthread_mutex_unlock(&vlan_l2tp_lock);
				return VlanID;
			}
		}
	}

	pthread_mutex_unlock(&vlan_l2tp_lock);
	IPACM_LOG(IPACM_LOG_ERR, "Could not find subnet 0x%X\n", ipv4_subnet);

	return 0;
}
#endif



int IPACM_Config::find_matching_vlan(uint16_t interface_index, struct vlan_iface_info *vlan_data)
{
	list<vlan_iface_info>::iterator it_vlan;

	IPACM_LOG(IPACM_LOG_DEBUG, "Extract vlan-id for interface index %d\n", interface_index);

	if(pthread_mutex_lock(&vlan_l2tp_lock) != 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to lock the mutex\n");
		return IPACM_FAILURE;
	}
	if(m_vlan_iface.empty()) {
			IPACM_LOG(IPACM_LOG_ERR, "No vlan entry added\n");
			pthread_mutex_unlock(&vlan_l2tp_lock);
			return IPACM_FAILURE;
	}

	for(it_vlan = m_vlan_iface.begin(); it_vlan != m_vlan_iface.end(); it_vlan++)
	{
		if(it_vlan->vlan_interface_index == interface_index)
		{
			strlcpy(vlan_data->vlan_iface_name, it_vlan->vlan_iface_name, IPA_RESOURCE_NAME_MAX);
			vlan_data->vlan_id = it_vlan->vlan_id;
			IPACM_LOG(IPACM_LOG_DEBUG, "Found vlan-id: %d for interface index: %d\n", it_vlan->vlan_id, interface_index);
			pthread_mutex_unlock(&vlan_l2tp_lock);
			return IPACM_SUCCESS;

		}
	}
	IPACM_LOG(IPACM_LOG_DEBUG, "No matching vlan interface found for interface index: %d\n", interface_index);
	pthread_mutex_unlock(&vlan_l2tp_lock);
	return IPACM_FAILURE;
}

#if defined(FEATURE_L2TP) || defined(FEATURE_VLAN_MPDN)
void IPACM_Config::add_vlan_iface(ipa_vlan_iface_info *data)
{
	list<vlan_iface_info>::iterator it_vlan;
	vlan_iface_info new_vlan_info;
	ipacm_cmd_q_data evt_data;
	ipacm_event_data_vlan *vlan_data;

	if(pthread_mutex_lock(&vlan_l2tp_lock) != 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to lock the mutex\n");
		return;
	}

#ifdef IPACM_RESTART_FUNCTIONALITY
	IPACM_LOG(IPACM_LOG_DEBUG, "add_vlan_done %d\n", data->add_vlan_done);
#endif

#ifdef IPA_VLAN_PRIORITY
	IPACM_LOG(IPACM_LOG_DEBUG, "priority %d\n", data->priority);
#endif

	IPACM_LOG(IPACM_LOG_DEBUG, "Vlan iface: %s vlan id: %d vlan if index %d\n", data->name, data->vlan_id, data->vlan_interface_index);
	for(it_vlan = m_vlan_iface.begin(); it_vlan != m_vlan_iface.end(); it_vlan++)
	{
		if(it_vlan->vlan_interface_index == data->vlan_interface_index)
		{
			IPACM_LOG(IPACM_LOG_WARN, "The vlan iface was added before with id %d\n", it_vlan->vlan_id);
			pthread_mutex_unlock(&vlan_l2tp_lock);
			return;
		}
	}
#ifdef FEATURE_L2TP
	if ((ipacm_l2tp_enable == IPACM_L2TP) || (ipacm_l2tp_enable == IPACM_L2TP_E2E))
	{
		list<l2tp_vlan_mapping_info>::iterator it_mapping;
		for(it_mapping = m_l2tp_vlan_mapping.begin(); it_mapping != m_l2tp_vlan_mapping.end(); it_mapping++)
		{
			if(strncmp(data->name, it_mapping->vlan_iface_name, sizeof(data->name)) == 0)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Found a mapping: l2tp iface %s.\n", it_mapping->l2tp_iface_name);
				it_mapping->vlan_id = data->vlan_id;
			}
		}
	}
#endif
#ifdef FEATURE_VLAN_MPDN
	if (IPACM_Iface::ipacmcfg->ipacm_mpdn_enable == TRUE)
	{
		AddNatIfaces(data->name);
		IPACM_LOG(IPACM_LOG_DEBUG, "Add VLAN iface %s to nat ifaces.\n", data->name);
	}
#endif
	memset(&new_vlan_info, 0 , sizeof(new_vlan_info));
	strlcpy(new_vlan_info.vlan_iface_name, data->name, sizeof(new_vlan_info.vlan_iface_name));
	if (!getLowerInterfaceName(new_vlan_info.vlan_iface_name, new_vlan_info.lower_iface_name)) {
		IPACM_LOG(IPACM_LOG_DEBUG, "getLowerInterfaceName failed\n");
	} else {
		IPACM_LOG(IPACM_LOG_DEBUG, "new_vlan_info.vlan_iface_name %s, new_vlan_info.lower_iface_name %s\n",
			new_vlan_info.vlan_iface_name, new_vlan_info.lower_iface_name);
	}
	new_vlan_info.vlan_id = data->vlan_id;
#ifdef IPA_VLAN_PRIORITY
	new_vlan_info.priority = data->priority;
#endif
	new_vlan_info.vlan_interface_index = data->vlan_interface_index;
	m_vlan_iface.push_front(new_vlan_info);
	pthread_mutex_unlock(&vlan_l2tp_lock);
#ifdef FEATURE_VLAN_MPDN
	if (IPACM_Iface::ipacmcfg->ipacm_mpdn_enable == TRUE)
	{
		ipacm_event_eth_bridge *evt_data_eth_bridge;
		ipacm_cmd_q_data eth_bridge_evt;

		evt_data_eth_bridge = (ipacm_event_eth_bridge*)malloc(sizeof(*evt_data_eth_bridge));
		if(evt_data_eth_bridge == NULL)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate memory.\n");
			return;
		}
		memset(evt_data_eth_bridge, 0, sizeof(*evt_data_eth_bridge));

		memcpy(evt_data_eth_bridge->iface_name, data->name,
			sizeof(evt_data_eth_bridge->iface_name));

		evt_data_eth_bridge->VlanID = data->vlan_id;

//#ifdef IPA_VLAN_PRIORITY
//		evt_data_eth_bridge->priority = data->priority;
//#endif

		eth_bridge_evt.evt_data = (void*)evt_data_eth_bridge;
		eth_bridge_evt.event = IPA_ETH_BRIDGE_ADD_VLAN_ID;

		IPACM_LOG(IPACM_LOG_DEBUG, "Posting event %s\n",
			IPACM_Iface::ipacmcfg->getEventName(eth_bridge_evt.event));
		IPACM_EvtDispatcher::PostEvt(&eth_bridge_evt);
	}
	/*
	 * Call IPA_NOTIFY_VLAN_UP which will allow LAN to check if VLAN PDN is up.
	 * This will handle scenario where add_vlan_iface is received after
	 * LAN IPA_NEW_ADDR have already been processed.
	 */
	vlan_data = (ipacm_event_data_vlan *)malloc(sizeof(*vlan_data));
	if(vlan_data == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate memory.\n");
		return;
	}
	vlan_data->vlan_id = data->vlan_id;
	evt_data.event = IPA_NOTIFY_VLAN_UP;
	evt_data.evt_data = (void*)vlan_data;
	IPACM_LOG(IPACM_LOG_DEBUG, "Posting IPA_NOTIFY_VLAN_UP event!\n");
	IPACM_EvtDispatcher::PostEvt(&evt_data);

#endif
#ifdef FEATURE_L2TP
	/* Query IPv6 addresses for this VLAN iface so that vlan_iface_ipv6_addr is
	 * populated via handle_vlan_iface_info() before any SESSION_CREATE arrives.
	 * Only done when L2TP is enabled — the decode path already applies the
	 * ULA (fd::/8) check and is_added_vlan_iface() guard before calling
	 * handle_vlan_iface_info(), so non-ULA addresses are silently ignored.
	 * Passing data->name scopes the RTM_GETADDR dump to this interface only. */
	if ((ipacm_l2tp_enable == IPACM_L2TP) || (ipacm_l2tp_enable == IPACM_L2TP_E2E))
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "Query IPv6 addr for vlan iface %s (L2TP enabled)\n", data->name);
		ipa_nl_query_ip_addr_info(AF_INET6, data->name);
	}
#endif

	/* Sending Getneigh to receive missing neighbor in case if missed early */
	IPACM_LOG(IPACM_LOG_DEBUG, "Query Getneigh for physical ifaces\n");
	ipa_nl_query_newneigh(AF_BRIDGE, data->name);

	return;
}

void IPACM_Config::restore_vlan_nat_ifaces(const char *phys_iface_name)
{
	list<vlan_iface_info>::iterator it_vlan;

	if(!phys_iface_name)
	{
		IPACM_LOG(IPACM_LOG_ERR, "got NULL iface_name\n");
		return;
	}

	if(pthread_mutex_lock(&vlan_l2tp_lock) != 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to lock the mutex\n");
		return;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "searching iface %s vlan interfaces to add to NAT devices\n", phys_iface_name);

	for(it_vlan = m_vlan_iface.begin(); it_vlan != m_vlan_iface.end(); it_vlan++)
	{
		if(is_iface_or_subiface_of(it_vlan->vlan_iface_name, phys_iface_name))
		{
			AddNatIfaces(it_vlan->vlan_iface_name);
			IPACM_LOG(IPACM_LOG_DEBUG, "restored VLAN iface %s to nat ifaces.\n", it_vlan->vlan_iface_name);
		}
	}

	pthread_mutex_unlock(&vlan_l2tp_lock);
	return;
}

void IPACM_Config::del_vlan_iface(ipa_vlan_iface_info *data)
{
	list<vlan_iface_info>::iterator it_vlan;
	vlan_iface_info *del_vlan_info = NULL;
	if(pthread_mutex_lock(&vlan_l2tp_lock) != 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to lock the mutex\n");
		return;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "Vlan iface: %s vlan id: %d\n", data->name, data->vlan_id);

#ifdef IPACM_RESTART_FUNCTIONALITY
	IPACM_LOG(IPACM_LOG_DEBUG, "add_vlan_done %d\n", data->add_vlan_done);
#endif

#ifdef IPA_VLAN_PRIORITY
	IPACM_LOG(IPACM_LOG_DEBUG, "priority %d\n", data->priority);
#endif
	for(it_vlan = m_vlan_iface.begin(); it_vlan != m_vlan_iface.end(); it_vlan++)
	{
		if(it_vlan->vlan_interface_index == data->vlan_interface_index)
		{
			auto eraseRes = mVlanInterfacesArchive.erase(*it_vlan);
			auto insertRes = mVlanInterfacesArchive.insert(*it_vlan).second;
			IPACM_LOG(IPACM_LOG_DEBUG, "Found the vlan interface. Update archive set (remove=%d followed by insert=%d), remove from list\n",
				eraseRes, insertRes);
			m_vlan_iface.erase(it_vlan);
			break;
		}
	}
#ifdef FEATURE_VLAN_MPDN
	if (IPACM_Iface::ipacmcfg->ipacm_mpdn_enable == TRUE)
	{
		DelNatIfaces(data->name);
		IPACM_LOG(IPACM_LOG_INFO, "Del VLAN iface %s to nat ifaces.\n", data->name);
	}
#endif
	pthread_mutex_unlock(&vlan_l2tp_lock);

#ifdef FEATURE_VLAN_MPDN
	if (IPACM_Iface::ipacmcfg->ipacm_mpdn_enable == TRUE)
	{
		ipacm_event_eth_bridge *evt_data_eth_bridge;
		ipacm_cmd_q_data eth_bridge_evt;
		del_vlan_info = (vlan_iface_info*)malloc(sizeof(*del_vlan_info));
		if(del_vlan_info == NULL)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate memory.\n");
			return;
		}

		/*
		 * Call IPA_NOTIFY_VLAN_DOWN to check clear the vlan info
		 * from LAN class when VLAN is down
		 */
		memset(del_vlan_info, 0, sizeof(*del_vlan_info));
		memcpy(del_vlan_info->vlan_iface_name, data->name,
			sizeof(del_vlan_info->vlan_iface_name));
		del_vlan_info->vlan_id = data->vlan_id;
		eth_bridge_evt.evt_data = (void*)del_vlan_info;
		eth_bridge_evt.event = IPA_NOTIFY_VLAN_DOWN;

		IPACM_LOG(IPACM_LOG_DEBUG, "Posting event %s\n",
			IPACM_Iface::ipacmcfg->getEventName(eth_bridge_evt.event));
		IPACM_EvtDispatcher::PostEvt(&eth_bridge_evt);

		evt_data_eth_bridge = (ipacm_event_eth_bridge*)malloc(sizeof(*evt_data_eth_bridge));
		if(evt_data_eth_bridge == NULL)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate memory.\n");
			return;
		}
		memset(evt_data_eth_bridge, 0, sizeof(*evt_data_eth_bridge));

		memcpy(evt_data_eth_bridge->iface_name, data->name,
			sizeof(evt_data_eth_bridge->iface_name));

		evt_data_eth_bridge->VlanID = data->vlan_id;

//#ifdef IPA_VLAN_PRIORITY
//		evt_data_eth_bridge->priority = data->priority;
//#endif
		eth_bridge_evt.evt_data = (void*)evt_data_eth_bridge;
		eth_bridge_evt.event = IPA_ETH_BRIDGE_DEL_VLAN_ID;

		IPACM_LOG(IPACM_LOG_DEBUG, "Posting event %s\n",
			IPACM_Iface::ipacmcfg->getEventName(eth_bridge_evt.event));
		IPACM_EvtDispatcher::PostEvt(&eth_bridge_evt);
	}
#endif

	return;
}

void IPACM_Config::handle_vlan_iface_info(ipacm_event_data_addr *data)
{
	list<vlan_iface_info>::iterator it_vlan;
	if(pthread_mutex_lock(&vlan_l2tp_lock) != 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to lock the mutex\n");
		return;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "Incoming vlan iface: %s IPv6 address: 0x%08x%08x%08x%08x\n", data->iface_name,
		data->ipv6_addr[0], data->ipv6_addr[1], data->ipv6_addr[2], data->ipv6_addr[3]);

	for(it_vlan = m_vlan_iface.begin(); it_vlan != m_vlan_iface.end(); it_vlan++)
	{
		if(it_vlan->vlan_interface_index == data->if_index)
		{

			IPACM_LOG(IPACM_LOG_DEBUG, "Found vlan iface: %s\n", it_vlan->vlan_iface_name);
			memcpy(it_vlan->vlan_iface_ipv6_addr, data->ipv6_addr,
				sizeof(it_vlan->vlan_iface_ipv6_addr));

#ifdef FEATURE_L2TP
			if ((ipacm_l2tp_enable == IPACM_L2TP) || (ipacm_l2tp_enable == IPACM_L2TP_E2E))
			{
				list<l2tp_vlan_mapping_info>::iterator it_mapping;

				for(it_mapping = m_l2tp_vlan_mapping.begin(); it_mapping != m_l2tp_vlan_mapping.end(); it_mapping++)
				{
					if(strncmp(it_mapping->vlan_iface_name, it_vlan->vlan_iface_name,
						sizeof(it_mapping->vlan_iface_name)) == 0)
					{
						IPACM_LOG(IPACM_LOG_DEBUG, "Found the l2tp-vlan mapping: l2tp %s\n", it_mapping->l2tp_iface_name);
						memcpy(it_mapping->vlan_iface_ipv6_addr, data->ipv6_addr,
							sizeof(it_mapping->vlan_iface_ipv6_addr));
					}
				}
				break;
			}
#endif
		}
	}

	if(it_vlan == m_vlan_iface.end())
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to find the vlan iface: %s\n", data->iface_name);
	}
	pthread_mutex_unlock(&vlan_l2tp_lock);

	return;
}

void IPACM_Config::del_l2tp_client_gw_info(ipacm_event_data_all *data, uint32_t *l2tp_gw_addr)
{
	list<l2tp_client_gw_info>::iterator it_l2tp_gw;

	if(data == NULL || l2tp_gw_addr == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Not valid GW info recieved\n");
		return;
	}
	if(pthread_mutex_lock(&vlan_l2tp_lock) != 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to lock the mutex\n");
		return;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "Incoming vlan client iface: %s IPv6 address: 0x%08x%08x%08x%08x\n", data->iface_name,
		data->ipv6_addr[0], data->ipv6_addr[1], data->ipv6_addr[2], data->ipv6_addr[3]);

	for(it_l2tp_gw = l2tp_session_gw_info.begin(); it_l2tp_gw != l2tp_session_gw_info.end(); it_l2tp_gw++)
	{
		if(!(memcmp(it_l2tp_gw->client_iface_name,data->iface_name,sizeof(data->iface_name))) &&
		(!(memcmp(it_l2tp_gw->client_ipv6_addr, data->ipv6_addr, sizeof(data->ipv6_addr)))) &&
		(!(memcmp(it_l2tp_gw->client_ipv6_gw_addr, l2tp_gw_addr, sizeof(it_l2tp_gw->client_ipv6_gw_addr)))))
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "GW info is clearing from the list\n");
			l2tp_session_gw_info.erase(it_l2tp_gw);
			pthread_mutex_unlock(&vlan_l2tp_lock);
			return;
		}
	}
	if(it_l2tp_gw == l2tp_session_gw_info.end())
	{
		IPACM_LOG(IPACM_LOG_ERR, "GW info is not present in list\n");
	}
	pthread_mutex_unlock(&vlan_l2tp_lock);
	return;
}

void IPACM_Config::handle_l2tp_client_gw_info(ipacm_event_data_all *data, uint32_t *l2tp_gw_addr)
{
	list<l2tp_vlan_mapping_info>::iterator it_mapping;
	list<vlan_iface_info>::iterator it_vlan;
	list<l2tp_client_gw_info>::iterator it_l2tp_gw;
	l2tp_client_gw_info new_mapping;
	uint8_t mac_addr[6]={0}, peer_client_mac[6];
	int i;
	bool rt_info = false;

	if(data == NULL || l2tp_gw_addr == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Not valid GW info recieved\n");
		return;
	}
	if(pthread_mutex_lock(&vlan_l2tp_lock) != 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to lock the mutex\n");
		return;
	}

	memset(&peer_client_mac, 0, sizeof(peer_client_mac));
	IPACM_LOG(IPACM_LOG_DEBUG, "Incoming vlan client iface: %s IPv6 address: 0x%08x%08x%08x%08x\n", data->iface_name,
		data->ipv6_addr[0], data->ipv6_addr[1], data->ipv6_addr[2], data->ipv6_addr[3]);

	memset(&new_mapping, 0, sizeof(new_mapping));

	for(it_l2tp_gw = l2tp_session_gw_info.begin(); it_l2tp_gw != l2tp_session_gw_info.end(); it_l2tp_gw++)
	{
		if(!(memcmp(it_l2tp_gw->client_iface_name,data->iface_name,sizeof(data->iface_name))) &&
		(!(memcmp(it_l2tp_gw->client_ipv6_addr, data->ipv6_addr, sizeof(data->ipv6_addr)))) &&
		(!(memcmp(it_l2tp_gw->client_ipv6_gw_addr, l2tp_gw_addr, sizeof(it_l2tp_gw->client_ipv6_gw_addr)))))
		{
			IPACM_LOG(IPACM_LOG_ERR, "Already GW info is updated\n");
			pthread_mutex_unlock(&vlan_l2tp_lock);
			return;
		}
	}
	if(it_l2tp_gw == l2tp_session_gw_info.end())
	{
		memcpy(&new_mapping.client_iface_name,data->iface_name,sizeof(data->iface_name));
		memcpy(&new_mapping.client_ipv6_addr, data->ipv6_addr, sizeof(data->ipv6_addr));
		memcpy(&new_mapping.client_ipv6_gw_addr, l2tp_gw_addr, sizeof(new_mapping.client_ipv6_gw_addr));
		memset(&new_mapping.client_mac, 0, sizeof(new_mapping.client_mac));
		IPACM_LOG(IPACM_LOG_DEBUG, "Added valid GW info to list\n");
	}

	for(it_vlan = m_vlan_iface.begin(); it_vlan != m_vlan_iface.end(); it_vlan++)
	{
		if(strncmp(it_vlan->vlan_iface_name, data->iface_name, sizeof(it_vlan->vlan_iface_name)) == 0)
		{
			for(i = 0 ; i < IPA_MAX_NUM_PEER_ULA; i++)
			{
				/* checking if neigh is already populated with peer client gw */
				if(memcmp(it_vlan->vlan_client_ipv6_addr[i], l2tp_gw_addr, sizeof(data->ipv6_addr)) == 0)
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "neigh is populated for peer neighour\n");
					memcpy(&peer_client_mac, &it_vlan->vlan_client_mac[i], sizeof(peer_client_mac));
					rt_info = true;
					break;
				}
			}
			if(rt_info == true)
			{
				break;
			}
		}
	}
	if((rt_info == false && ((memcmp(&peer_client_mac, &mac_addr, sizeof(peer_client_mac)) == 0) || (it_vlan == m_vlan_iface.end()))))
	{
		IPACM_LOG(IPACM_LOG_ERR, "neigh is not populated for peer neighour\n");
		goto end;
	}
	else
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "updated peer neighour mac %x:%x:%x:%x:%x:%x\n", peer_client_mac[0], peer_client_mac[1], peer_client_mac[2],
			peer_client_mac[3], peer_client_mac[4], peer_client_mac[5]);
		memcpy(&new_mapping.client_mac, &peer_client_mac, sizeof(peer_client_mac));
	}

	if ((ipacm_l2tp_enable == IPACM_L2TP) || (ipacm_l2tp_enable == IPACM_L2TP_E2E))
	{
		for(it_mapping = m_l2tp_vlan_mapping.begin(); it_mapping != m_l2tp_vlan_mapping.end(); it_mapping++)
		{
			/* checking if l2tp client addr and gw client addr matching or not to update mac */
			if((strncmp(it_mapping->vlan_iface_name, data->iface_name, sizeof(it_mapping->vlan_iface_name)) == 0) &&
			(!memcmp(it_mapping->vlan_client_ipv6_addr, data->ipv6_addr, sizeof(it_mapping->vlan_client_ipv6_addr))))
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "tunnel gateway ip and neigh mac is added\n");
				memcpy(it_mapping->vlan_client_ipv6_gw_addr, l2tp_gw_addr, sizeof(it_mapping->vlan_client_ipv6_gw_addr));
				memcpy(it_mapping->vlan_client_mac, &peer_client_mac, sizeof(it_mapping->vlan_client_mac));
			}
		}
	}
end:
	l2tp_session_gw_info.push_front(new_mapping);
	pthread_mutex_unlock(&vlan_l2tp_lock);
}

void IPACM_Config::del_l2tp_vlan_client_info(ipacm_event_data_all *data)
{
	list<vlan_iface_info>::iterator it_vlan;
	int i;

	if(pthread_mutex_lock(&vlan_l2tp_lock) != 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to lock the mutex\n");
		return;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "Incoming vlan client iface: %s IPv6 address: 0x%08x%08x%08x%08x\n", data->iface_name,
		data->ipv6_addr[0], data->ipv6_addr[1], data->ipv6_addr[2], data->ipv6_addr[3]);
	IPACM_LOG(IPACM_LOG_DEBUG, "MAC address: 0x%02x::%02x::%02x::%02x::%02x::%02x\n", data->mac_addr[0], data->mac_addr[1],
		data->mac_addr[2], data->mac_addr[3], data->mac_addr[4], data->mac_addr[5]);
	for(it_vlan = m_vlan_iface.begin(); it_vlan != m_vlan_iface.end(); it_vlan++)
	{
		if(it_vlan->vlan_interface_index == data->if_index)
		{
			for(i = 0 ; i < IPA_MAX_NUM_PEER_ULA; i++)
			{
				if(memcmp(it_vlan->vlan_client_ipv6_addr[i], data->ipv6_addr, sizeof(data->ipv6_addr)) == 0 &&
				memcmp(it_vlan->vlan_client_mac[i], data->mac_addr, sizeof(data->mac_addr)) == 0)
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "Vlan client info found clearing the info\n");
					memset(it_vlan->vlan_client_mac[i], 0 , sizeof(data->mac_addr));
					memset(it_vlan->vlan_client_ipv6_addr[i], 0 , sizeof(it_vlan->vlan_client_ipv6_addr[i]));
					pthread_mutex_unlock(&vlan_l2tp_lock);
					return;
				}

			}
			/* updating new vlan info to the list */
			if(i == IPA_MAX_NUM_PEER_ULA)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "no Vlan client info found to clear the info\n");
				break;
			}
		}
	}
	pthread_mutex_unlock(&vlan_l2tp_lock);
	return;
}

void IPACM_Config::handle_vlan_client_info(ipacm_event_data_all *data)
{
	list<l2tp_vlan_mapping_info>::iterator it_mapping;
	list<vlan_iface_info>::iterator it_vlan;
	list<l2tp_client_gw_info>::iterator it_l2tp_gw;
	uint8_t mac_addr[6]={0};
	int i, index = IPA_MAX_NUM_PEER_ULA;
	bool update_free_index = false;

	if(pthread_mutex_lock(&vlan_l2tp_lock) != 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to lock the mutex\n");
		return;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "Incoming vlan client iface: %s IPv6 address: 0x%08x%08x%08x%08x\n", data->iface_name,
		data->ipv6_addr[0], data->ipv6_addr[1], data->ipv6_addr[2], data->ipv6_addr[3]);
	IPACM_LOG(IPACM_LOG_DEBUG, "MAC address: 0x%02x::%02x::%02x::%02x::%02x::%02x\n", data->mac_addr[0], data->mac_addr[1],
		data->mac_addr[2], data->mac_addr[3], data->mac_addr[4], data->mac_addr[5]);
	for(it_vlan = m_vlan_iface.begin(); it_vlan != m_vlan_iface.end(); it_vlan++)
	{
		if(strncmp(it_vlan->vlan_iface_name, data->iface_name, sizeof(it_vlan->vlan_iface_name)) == 0)
		{
			for(i = 0 ; i < IPA_MAX_NUM_PEER_ULA; i++)
			{
				if(memcmp(it_vlan->vlan_client_ipv6_addr[i], data->ipv6_addr, sizeof(data->ipv6_addr)) == 0 &&
				memcmp(it_vlan->vlan_client_mac[i], data->mac_addr, sizeof(data->mac_addr)) == 0)
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "Vlan client info has been populated before, return.\n");
					pthread_mutex_unlock(&vlan_l2tp_lock);
					return;
				}
				else if((it_vlan->vlan_client_ipv6_addr[i][0] == 0) && (it_vlan->vlan_client_ipv6_addr[i][1] == 0) &&
				(it_vlan->vlan_client_ipv6_addr[i][2] == 0) && (it_vlan->vlan_client_ipv6_addr[i][3] == 0) && !update_free_index)
				{
					update_free_index = true;
					index = i;
				}
			}
			/* updating new vlan info to the list */
			if(index != IPA_MAX_NUM_PEER_ULA && update_free_index)
			{
				memcpy(&it_vlan->vlan_client_mac[index], data->mac_addr, sizeof(data->mac_addr));
				memcpy(&it_vlan->vlan_client_ipv6_addr[index], data->ipv6_addr, sizeof(data->ipv6_addr));
				break;
			}
		}
	}

	for(it_l2tp_gw = l2tp_session_gw_info.begin(); it_l2tp_gw != l2tp_session_gw_info.end(); it_l2tp_gw++)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "GW vlan client iface: %s GW IPv6 address: 0x%08x%08x%08x%08x\n", it_l2tp_gw->client_iface_name,
		it_l2tp_gw->client_ipv6_gw_addr[0], it_l2tp_gw->client_ipv6_gw_addr[1], it_l2tp_gw->client_ipv6_gw_addr[2], it_l2tp_gw->client_ipv6_gw_addr[3]);
		/* checking if gw is populated or not, if populated updating mac to gw list */
		if(!(memcmp(it_l2tp_gw->client_iface_name, data->iface_name,sizeof(data->iface_name))) &&
		(!(memcmp(it_l2tp_gw->client_ipv6_gw_addr, data->ipv6_addr, sizeof(data->ipv6_addr)))))
		{
			if(memcmp(mac_addr, it_l2tp_gw->client_mac, sizeof(it_l2tp_gw->client_mac)) == 0)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Already GW info is updated , now mac is updating\n");
				memcpy(it_l2tp_gw->client_mac, data->mac_addr, sizeof(data->mac_addr));
			}
		}
	}

#ifdef FEATURE_L2TP
	if ((ipacm_l2tp_enable == IPACM_L2TP) || (ipacm_l2tp_enable == IPACM_L2TP_E2E))
	{
		for(it_mapping = m_l2tp_vlan_mapping.begin(); it_mapping != m_l2tp_vlan_mapping.end(); it_mapping++)
		{
			if(strncmp(it_mapping->vlan_iface_name, data->iface_name, sizeof(it_mapping->vlan_iface_name)) == 0)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Found vlan iface in l2tp mapping list: %s, l2tp iface: %s\n", it_mapping->vlan_iface_name,
					it_mapping->l2tp_iface_name);
				memcpy(it_mapping->vlan_client_mac, data->mac_addr, sizeof(it_mapping->vlan_client_mac));
			}
                        for(it_l2tp_gw = l2tp_session_gw_info.begin(); it_l2tp_gw != l2tp_session_gw_info.end(); it_l2tp_gw++)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "GW vlan client iface: %s GW IPv6 address: 0x%08x%08x%08x%08x\n", it_l2tp_gw->client_iface_name,
					it_l2tp_gw->client_ipv6_gw_addr[0], it_l2tp_gw->client_ipv6_gw_addr[1], it_l2tp_gw->client_ipv6_gw_addr[2], it_l2tp_gw->client_ipv6_gw_addr[3]);
				/* checking if gw is populated or not, if populated updating mac to gw list */
				if(!(memcmp(it_l2tp_gw->client_iface_name, data->iface_name,sizeof(data->iface_name))) &&
					!(memcmp(it_l2tp_gw->client_ipv6_gw_addr, data->ipv6_addr, sizeof(data->ipv6_addr))) &&
					!(memcmp(it_mapping->vlan_client_ipv6_addr, it_l2tp_gw->client_ipv6_addr, sizeof(it_l2tp_gw->client_ipv6_addr))))
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "Got the neighour for %s vlan iface GW, with proper v6 address So copying the mac.\n",
						it_mapping->l2tp_iface_name);
					memcpy(it_mapping->vlan_client_mac, data->mac_addr, sizeof(data->mac_addr));
				}
			}
		}
	}
#endif
	pthread_mutex_unlock(&vlan_l2tp_lock);

	return;
}
#endif

#ifdef FEATURE_VLAN_MPDN

void IPACM_Config::post_eth_bridge_add_vlan_id_event(const char *iface_name)
{
    list<vlan_iface_info>::iterator it_vlan;
    ipacm_cmd_q_data eth_bridge_evt;
    ipacm_event_eth_bridge *evt_data_eth_bridge = NULL;

    if(NULL == iface_name)
    {
        IPACM_LOG(IPACM_LOG_ERR, "Invalid iface name received.\n");
        return;
    }

    if(pthread_mutex_lock(&vlan_l2tp_lock) != 0)
    {
        IPACM_LOG(IPACM_LOG_ERR, "Unable to lock the mutex\n");
        return;
    }

    for(it_vlan = m_vlan_iface.begin(); it_vlan != m_vlan_iface.end(); it_vlan++)
    {
        if (is_iface_or_subiface_of(it_vlan->vlan_iface_name, iface_name))
        {
            evt_data_eth_bridge = (ipacm_event_eth_bridge*)malloc(sizeof(*evt_data_eth_bridge));
            if(evt_data_eth_bridge == NULL)
            {
                IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate memory.\n");
                pthread_mutex_unlock(&vlan_l2tp_lock);
                return;
            }
            memset(&eth_bridge_evt, 0, sizeof(ipacm_cmd_q_data));
            memset(evt_data_eth_bridge, 0, sizeof(*evt_data_eth_bridge));

            memcpy(evt_data_eth_bridge->iface_name, it_vlan->vlan_iface_name,
                    sizeof(evt_data_eth_bridge->iface_name));

            evt_data_eth_bridge->VlanID = it_vlan->vlan_id;

            eth_bridge_evt.evt_data = (void*)evt_data_eth_bridge;
            eth_bridge_evt.event = IPA_ETH_BRIDGE_ADD_VLAN_ID;
            IPACM_LOG(IPACM_LOG_DEBUG, "Posting event IPA_ETH_BRIDGE_ADD_VLAN_ID for Iface[%s][%s], vid[%d], posting event\n",
                    iface_name, it_vlan->vlan_iface_name, it_vlan->vlan_id);
            IPACM_EvtDispatcher::PostEvt(&eth_bridge_evt);
        }
    }
    pthread_mutex_unlock(&vlan_l2tp_lock);
}

void IPACM_Config::get_vlan_mode_ifaces()
{
	struct ipa_ioc_get_vlan_mode vlan_mode;
	int retval;

	for(int i = 0; i < IPA_VLAN_IF_MAX; i++)
	{
		vlan_mode.iface = static_cast<ipa_vlan_ifaces>(i);
		retval = ioctl(m_fd, IPA_IOC_GET_VLAN_MODE, &vlan_mode);
		if(retval)
		{
			IPACM_LOG(IPACM_LOG_ERR, "failed reading vlan mode for %d, error %d\n", i ,retval);
			vlan_devices[i] = 0;
		}
		else
		{
			vlan_devices[i] = vlan_mode.is_vlan_mode;
		}
	}
#if IPA_ETH_API_VER >= 2
	IPACM_LOG(IPACM_LOG_DEBUG, "modes are EMAC %d, ETH0 %d, ETH1 %d, RNDIS %d, ECM %d, WLAN %d, MHI_ETH %d\n",
		vlan_devices[IPA_VLAN_IF_EMAC],
		vlan_devices[IPA_VLAN_IF_ETH0],
		vlan_devices[IPA_VLAN_IF_ETH1],
		vlan_devices[IPA_VLAN_IF_RNDIS],
		vlan_devices[IPA_VLAN_IF_ECM],
		vlan_devices[IPA_VLAN_IF_WLAN],
		vlan_devices[IPA_VLAN_IF_MHI_ETH]);
#else
	IPACM_LOG(IPACM_LOG_DEBUG, "modes are EMAC %d, RNDIS %d, ECM %d\n",
		vlan_devices[IPA_VLAN_IF_EMAC],
		vlan_devices[IPA_VLAN_IF_RNDIS],
		vlan_devices[IPA_VLAN_IF_ECM]);
#endif
}

void IPACM_Config::add_vlan_bridge(ipacm_event_data_all *data_all)
{
	uint8_t testmac[IPA_MAC_ADDR_SIZE];
	ipa_bridge_vlan_mapping_info mapping_info;

	memset(testmac, 0, IPA_MAC_ADDR_SIZE);
	memset(&mapping_info, 0, sizeof(mapping_info));

	strlcpy(mapping_info.bridge_name, data_all->iface_name, IF_NAME_LEN);

	for(int i = 0; i < IPA_MAX_NUM_BRIDGES; i++)
	{
		if(strcmp(data_all->iface_name, IPACM_Iface::ipacmcfg->vlan_bridges[i].bridge_name) == 0)
		{
			IPACM_LOG(IPACM_LOG_WARN, "bridge %s already exist with MAC %02x:%02x:%02x:%02x:%02x:%02x\n ignoring\n",
				data_all->iface_name, IPACM_Iface::ipacmcfg->vlan_bridges[i].bridge_mac[0],
				IPACM_Iface::ipacmcfg->vlan_bridges[i].bridge_mac[1],
				IPACM_Iface::ipacmcfg->vlan_bridges[i].bridge_mac[2],
				IPACM_Iface::ipacmcfg->vlan_bridges[i].bridge_mac[3],
				IPACM_Iface::ipacmcfg->vlan_bridges[i].bridge_mac[4],
				IPACM_Iface::ipacmcfg->vlan_bridges[i].bridge_mac[5]);
			return;
		}
		/* no MAC was assigned before i.e. this is the first unused entry*/
		else if(!memcmp(IPACM_Iface::ipacmcfg->vlan_bridges[i].bridge_mac, testmac, IPA_MAC_ADDR_SIZE))
		{
			bool default_bridge = false;

			if(strcmp(ipa_virtual_iface_name, data_all->iface_name) == 0)
			{
				default_bridge = true;
			}

			if(get_bridge_vlan_mapping(&mapping_info))
			{
				if(default_bridge)
				{
					IPACM_LOG(IPACM_LOG_WARN, "default bridge doesn't have vlan mapping\n");
				}
				else
				{
					/* mapping may arrive later and information will be updated then */
					IPACM_LOG(IPACM_LOG_ERR, "no bridge vlan mapping found for bridge %s, not adding\n", data_all->iface_name);
					return;
				}
			}

			vlan_bridges[i].bridge_netmask = mapping_info.subnet_mask;
			vlan_bridges[i].bridge_ipv4_addr = mapping_info.bridge_ipv4;
			strlcpy(vlan_bridges[i].bridge_name, data_all->iface_name, IF_NAME_LEN);
			vlan_bridges[i].associate_VID = mapping_info.vlan_id;
			IPACM_LOG(IPACM_LOG_DEBUG, "bridge (%s) mask 0x%X, address 0x%X, VID %d, lan2lan_sw %d\n", data_all->iface_name,
				mapping_info.subnet_mask,
				mapping_info.bridge_ipv4,
				mapping_info.vlan_id,
				mapping_info.lan2lan_sw);

			struct ifreq ifr;
			int fd;

			fd = socket(AF_INET, SOCK_DGRAM, 0);
			memset(&ifr, 0, sizeof(struct ifreq));
			ifr.ifr_addr.sa_family = AF_INET;
			strlcpy(ifr.ifr_name, data_all->iface_name, sizeof(ifr.ifr_name));
			if(ioctl(fd, SIOCGIFHWADDR, &ifr) < 0)
			{
				IPACM_LOG(IPACM_LOG_ERR, "unable to retrieve (%s) bridge MAC\n", ifr.ifr_name);
				vlan_bridges[i].bridge_netmask = 0;
				vlan_bridges[i].bridge_ipv4_addr = 0;
				vlan_bridges[i].associate_VID = 0;
				close(fd);
				return;
			}
			memcpy(vlan_bridges[i].bridge_mac,
				ifr.ifr_hwaddr.sa_data,
				sizeof(vlan_bridges[i].bridge_mac));
			IPACM_LOG(IPACM_LOG_DEBUG, "got bridge MAC using IOCTL\n");
			if(default_bridge)
			{
				memcpy(IPACM_Iface::ipacmcfg->bridge_mac,
					ifr.ifr_hwaddr.sa_data,
					sizeof(IPACM_Iface::ipacmcfg->bridge_mac));

				IPACM_Iface::ipacmcfg->ipa_bridge_enable = true;

				IPACM_LOG(IPACM_LOG_DEBUG,"set default bridge flag dev %s\n",
					data_all->iface_name);
			}
			close(fd);
			IPACM_LOG(IPACM_LOG_DEBUG, "added bridge named %s, MAC %02x:%02x:%02x:%02x:%02x:%02x\n",
				IPACM_Iface::ipacmcfg->vlan_bridges[i].bridge_name,
				IPACM_Iface::ipacmcfg->vlan_bridges[i].bridge_mac[0],
				IPACM_Iface::ipacmcfg->vlan_bridges[i].bridge_mac[1],
				IPACM_Iface::ipacmcfg->vlan_bridges[i].bridge_mac[2],
				IPACM_Iface::ipacmcfg->vlan_bridges[i].bridge_mac[3],
				IPACM_Iface::ipacmcfg->vlan_bridges[i].bridge_mac[4],
				IPACM_Iface::ipacmcfg->vlan_bridges[i].bridge_mac[5]);
			return;
		}
	}
	IPACM_LOG(IPACM_LOG_ERR, "couldn't find an empty cell for new bridge\n");
}

ipacm_bridge *IPACM_Config::get_vlan_bridge(char *name)
{
	if (!name || name[0] == '\0')
		return NULL;

	for(int i = 0; i < IPA_MAX_NUM_BRIDGES; i++)
	{
		if(strcmp(name, IPACM_Iface::ipacmcfg->vlan_bridges[i].bridge_name) == 0)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "found bridge %s with MAC %02x:%02x:%02x:%02x:%02x:%02x\n",
				IPACM_Iface::ipacmcfg->vlan_bridges[i].bridge_name,
				IPACM_Iface::ipacmcfg->vlan_bridges[i].bridge_mac[0],
				IPACM_Iface::ipacmcfg->vlan_bridges[i].bridge_mac[1],
				IPACM_Iface::ipacmcfg->vlan_bridges[i].bridge_mac[2],
				IPACM_Iface::ipacmcfg->vlan_bridges[i].bridge_mac[3],
				IPACM_Iface::ipacmcfg->vlan_bridges[i].bridge_mac[4],
				IPACM_Iface::ipacmcfg->vlan_bridges[i].bridge_mac[5]);

			return &IPACM_Iface::ipacmcfg->vlan_bridges[i];
		}
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "no bridge %s exists\n", name);
	return NULL;
}

ipacm_bridge *IPACM_Config::get_vlan_bridge_from_vid(uint16_t vlan_id)
{
	IPACM_LOG(IPACM_LOG_DEBUG, "Getting VLAN Bridge from VID: %d\n", vlan_id);
	if(is_dummy_VID(vlan_id))
	{
		ipa_bridge_vlan_mapping_info mapping_info = {};
		mapping_info.vlan_id = vlan_id;
		if(get_bridge_vlan_mapping(&mapping_info, true))
			return NULL;

		if(mapping_info.bridge_name[0] == '\0')
		{
			IPACM_LOG(IPACM_LOG_WARN, "Bridge name not found for dummy VID %d\n", vlan_id);
			return NULL;
		}

		// Now get the actual bridge using the bridge name directly
		ipacm_bridge* bridge = get_vlan_bridge(mapping_info.bridge_name);
		if(bridge)
		{
			IPACM_LOG(IPACM_LOG_INFO, "Found bridge %s for dummy VID %d\n",
				mapping_info.bridge_name, vlan_id);
			return bridge;
		}
		return NULL;
	}

	for(int i = 0; i < IPA_MAX_NUM_BRIDGES; i++)
	{
		if(vlan_id == IPACM_Iface::ipacmcfg->vlan_bridges[i].associate_VID)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "found bridge %s with associate_VID %d\n",
					IPACM_Iface::ipacmcfg->vlan_bridges[i].bridge_name,
					IPACM_Iface::ipacmcfg->vlan_bridges[i].associate_VID);

			return &IPACM_Iface::ipacmcfg->vlan_bridges[i];
		}
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "no bridge with vlan-id %d exists\n", vlan_id);
	return NULL;
}

bool IPACM_Config::is_added_vlan_iface(char *iface_name)
{
	list<vlan_iface_info>::iterator it_vlan;
	bool ret = false;

	if(pthread_mutex_lock(&vlan_l2tp_lock) != 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to lock the mutex\n");
		return false;
	}

	for(it_vlan = m_vlan_iface.begin(); it_vlan != m_vlan_iface.end(); it_vlan++)
	{
		if(strncmp(it_vlan->vlan_iface_name, iface_name, sizeof(it_vlan->vlan_iface_name)) == 0)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Found vlan iface in vlan list: %s\n", it_vlan->vlan_iface_name);
			ret = true;
			break;
		}
	}

	pthread_mutex_unlock(&vlan_l2tp_lock);

	return ret;
}

bool IPACM_Config::iface_in_vlan_mode(const char *interfaceName) {
	IPACM_LOG(IPACM_LOG_DEBUG, "iface %s is getting checked if it is vlan\n", interfaceName);
	string nameToCheck = getNameForVlanQuery(interfaceName);

	if (strstr(nameToCheck.c_str(), "mhi_eth0")) {
		IPACM_LOG(IPACM_LOG_DEBUG, "mhi_eth0 vlan mode %d\n", vlan_devices[IPA_VLAN_IF_MHI_ETH]);
		return vlan_devices[IPA_VLAN_IF_MHI_ETH];
	}
#if IPA_ETH_API_VER >= 2
	/**
	 *  Differentiate Dual NIC mode where interface name is either
	 *  [eth0|eth1] and legacy while where name is always "eth0".
	 */
	if (strstr(nameToCheck.c_str(), "eth0")) {
		IPACM_LOG(IPACM_LOG_DEBUG, "eth0 vlan mode %d\n", vlan_devices[IPA_VLAN_IF_ETH0]);
		return vlan_devices[IPA_VLAN_IF_ETH0] || vlan_devices[IPA_VLAN_IF_EMAC];
	}
	if (strstr(nameToCheck.c_str(), "eth1")) {
		IPACM_LOG(IPACM_LOG_DEBUG, "eth1 vlan mode %d\n", vlan_devices[IPA_VLAN_IF_ETH1]);
		return vlan_devices[IPA_VLAN_IF_ETH1] || vlan_devices[IPA_VLAN_IF_EMAC];
	}
#endif
	if (strstr(nameToCheck.c_str(), "eth") || strstr(nameToCheck.c_str(), "macsec")) {
		IPACM_LOG(IPACM_LOG_DEBUG, "eth vlan mode %d\n", vlan_devices[IPA_VLAN_IF_EMAC]);
		return vlan_devices[IPA_VLAN_IF_EMAC];
	}
	if (strstr(nameToCheck.c_str(), "rndis")) {
		IPACM_LOG(IPACM_LOG_DEBUG, "rndis vlan mode %d\n", vlan_devices[IPA_VLAN_IF_RNDIS]);
		return vlan_devices[IPA_VLAN_IF_RNDIS];
	}
	if (strstr(nameToCheck.c_str(), "ecm")) {
		IPACM_LOG(IPACM_LOG_DEBUG, "ecm vlan mode %d\n", vlan_devices[IPA_VLAN_IF_ECM]);
		return vlan_devices[IPA_VLAN_IF_ECM];
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "iface %s did not match any known ifaces\n", nameToCheck.c_str());
	return false;
}

int IPACM_Config::get_iface_vlan_ids(char *phys_iface_name, uint16_t *Ids)
{
	list<vlan_iface_info>::iterator it_vlan;
	int cnt = 0;
#ifdef IPA_L2TP_TUNNEL_UDP
	list<l2tp_vlan_mapping_info>::iterator it_mapping;
#endif


	if(!Ids)
	{
		IPACM_LOG(IPACM_LOG_ERR, "got NULL Ids array\n");
		return IPACM_FAILURE;
	}

	if(pthread_mutex_lock(&vlan_l2tp_lock) != 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to lock the mutex\n");
		return false;
	}

	/* entries are "<phys>.<id>", or the bare name for a non-VLAN iface (dummy mapping) */
	for(it_vlan = m_vlan_iface.begin(); it_vlan != m_vlan_iface.end() && cnt < IPA_MAX_NUM_OFFLOAD_VLANS; it_vlan++)
	{
		if(is_iface_or_subiface_of(it_vlan->vlan_iface_name, phys_iface_name))
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Found vlan iface in vlan list: %s\n", it_vlan->vlan_iface_name);
			Ids[cnt] = it_vlan->vlan_id;
			cnt++;
		}
	}

#ifdef IPA_L2TP_TUNNEL_UDP
	for(it_mapping = m_l2tp_vlan_mapping.begin(); it_mapping != m_l2tp_vlan_mapping.end(); it_mapping++)
	{
		if(is_iface_or_subiface_of(it_mapping->vlan_iface_name, phys_iface_name))
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Found l2tp dummy vlan id: %d\n", it_mapping->l2tp_bridge_vlan_id);
			Ids[cnt] = it_mapping->l2tp_bridge_vlan_id;
			cnt++;
		}
	}
#endif

	pthread_mutex_unlock(&vlan_l2tp_lock);

	IPACM_LOG(IPACM_LOG_DEBUG, "found %d vlan interfaces for dev %s\n", cnt, phys_iface_name);

	while(cnt < IPA_MAX_NUM_OFFLOAD_VLANS)
	{
		Ids[cnt] = 0;
		cnt++;
	}

	return IPACM_SUCCESS;
}
#ifdef IPA_VLAN_PRIORITY
	int IPACM_Config::get_vlan_id(char *iface_name, uint16_t *vlan_id, uint8_t *priority)
#else
	int IPACM_Config::get_vlan_id(char *iface_name, uint16_t *vlan_id)
#endif
{
	list<vlan_iface_info>::iterator it_vlan;
#ifdef IPA_L2TP_TUNNEL_UDP
	list<l2tp_vlan_mapping_info>::iterator it_mapping;
#endif
	int ret = IPACM_FAILURE;

	if(pthread_mutex_lock(&vlan_l2tp_lock) != 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to lock the mutex\n");
		return IPACM_FAILURE;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "Query for VLANS on iface %s \n", iface_name);

	for(it_vlan = m_vlan_iface.begin(); it_vlan != m_vlan_iface.end(); it_vlan++)
	{
		if(strncmp(it_vlan->vlan_iface_name, iface_name, sizeof(it_vlan->vlan_iface_name)) == 0)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Found vlan iface in vlan list: %s, vlan-id %d \n", it_vlan->vlan_iface_name, it_vlan->vlan_id);
			*vlan_id = it_vlan->vlan_id;
#ifdef IPA_VLAN_PRIORITY
			IPACM_LOG(IPACM_LOG_DEBUG, "with priority %d \n", it_vlan->priority);
			if(priority != NULL)
				*priority = it_vlan->priority;
#endif
			ret = IPACM_SUCCESS;
			break;
		}
	}

	if (ret != IPACM_SUCCESS) {
		const struct vlan_iface_info archivedVlanInfo = getArchivedVlanInterfaceInfo(iface_name);
		IPACM_LOG(IPACM_LOG_DEBUG, "Archived VLAN interface: vlan_iface_name:%s, lower_iface_name:%s, vlan_id:%hu\n",
			archivedVlanInfo.vlan_iface_name, archivedVlanInfo.lower_iface_name, archivedVlanInfo.vlan_id);
		if (!string(archivedVlanInfo.vlan_iface_name).empty()) {
			*vlan_id = archivedVlanInfo.vlan_id;
			ret = IPACM_SUCCESS;
		}
	}
#ifdef IPA_L2TP_TUNNEL_UDP
	for(it_mapping = m_l2tp_vlan_mapping.begin(); it_mapping != m_l2tp_vlan_mapping.end(); it_mapping++)
	{
		if(strncmp(it_mapping->l2tp_iface_name, iface_name, sizeof(it_mapping->l2tp_iface_name)) == 0)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Found l2tp iface in l2tp vlan list: %s, l2tp vlan id: %d\n",
				it_mapping->l2tp_iface_name, it_mapping->l2tp_bridge_vlan_id);
			/* setting l2tp bridge vlan id */
			*vlan_id = it_mapping->l2tp_bridge_vlan_id;
			ret = IPACM_SUCCESS;
			break;
		}
	}
#endif

	pthread_mutex_unlock(&vlan_l2tp_lock);

	return ret;
}
#endif


void IPACM_Config::get_ifaces_from_vid(
    uint16_t vlan_id,
    std::list<std::array<char, IPA_RESOURCE_NAME_MAX>>& iface_list)
{
	if(pthread_mutex_lock(&vlan_l2tp_lock) != 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to lock the mutex\n");
		return;
	}
	for (auto it_vlan = m_vlan_iface.begin();
			it_vlan != m_vlan_iface.end();
			++it_vlan)
	{
		if (it_vlan->vlan_id == vlan_id)
		{
			std::array<char, IPA_RESOURCE_NAME_MAX> iface = {};
			memcpy(iface.data(), it_vlan->vlan_iface_name, sizeof(it_vlan->vlan_iface_name));
			IPACM_LOG(IPACM_LOG_DEBUG, "copied  %s iface to the list\n", it_vlan->vlan_iface_name);
			iface_list.push_back(iface);
		}
	}
	pthread_mutex_unlock(&vlan_l2tp_lock);
}

#if defined(FEATURE_L2TP)
void IPACM_Config::add_l2tp_vlan_mapping(l2tp_session_info *data)
{
	list<l2tp_vlan_mapping_info>::iterator it_mapping;
	list<vlan_iface_info>::iterator it_vlan;
	list<l2tp_tunnel_info>::iterator it_tunnel;
	l2tp_vlan_mapping_info new_mapping;
	list<l2tp_client_gw_info>::iterator it_l2tp_gw;
	uint8_t mac_addr[6];
	uint32_t l2tp_ipv6_addr[4];
	int i = 0;
	memset(mac_addr,0,sizeof(mac_addr));
	if(pthread_mutex_lock(&vlan_l2tp_lock) != 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to lock the mutex\n");
		return;
	}

	if(num_ipa_l2tp_session > MAX_L2TP_SESSION)
	{
		IPACM_LOG(IPACM_LOG_ERR, "max %d l2tp session already\n", num_ipa_l2tp_session);
		pthread_mutex_unlock(&vlan_l2tp_lock);
		return;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "L2tp iface: %s session id: %d tunnel id: %d\n", data->l2tp_iface_name,
					data->l2tp_session_id, data->l2tp_tunnel_id);
	/* Get tunnel info for the session */
	for(it_tunnel = l2tp_tunnels.begin(); it_tunnel != l2tp_tunnels.end(); it_tunnel++)
	{
		if(it_tunnel->l2tp_tunnel_id == data->l2tp_tunnel_id)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "tunnel info found for session id %d\n", data->l2tp_session_id);
			break;
		}
	}
	/* Get Vlan info for the session comparing tunnel src v6 address to vlan v6 address*/
	for(it_vlan = m_vlan_iface.begin(); it_vlan != m_vlan_iface.end(); it_vlan++)
	{
		if(it_vlan->vlan_iface_ipv6_addr[0] == it_tunnel->src_ipv6_addr[0] &&
			it_vlan->vlan_iface_ipv6_addr[1] == it_tunnel->src_ipv6_addr[1] &&
			it_vlan->vlan_iface_ipv6_addr[2] == it_tunnel->src_ipv6_addr[2] &&
			it_vlan->vlan_iface_ipv6_addr[3] == it_tunnel->src_ipv6_addr[3])
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Found vlan iface with id %d\n", it_vlan->vlan_id);
			for(i = 0 ; i < IPA_MAX_NUM_PEER_ULA; i++)
			{
				if((memcmp(mac_addr, it_vlan->vlan_client_mac[i], sizeof(it_vlan->vlan_client_mac[i])) != 0) &&
					(it_vlan->vlan_client_ipv6_addr[i][0] != 0) &&
					(it_vlan->vlan_client_ipv6_addr[i][1] != 0) &&
					(it_vlan->vlan_client_ipv6_addr[i][2] != 0) &&
					(it_vlan->vlan_client_ipv6_addr[i][3] != 0))
				{
					break;
				}
			}
			if( i == IPA_MAX_NUM_PEER_ULA)
			{
				// No client found in list assign first one
				i = 0;
			}
			break;
		}
	}
	for(it_mapping = m_l2tp_vlan_mapping.begin(); it_mapping != m_l2tp_vlan_mapping.end(); it_mapping++)
	{
		if(strncmp(data->l2tp_iface_name, it_mapping->l2tp_iface_name,
			sizeof(data->l2tp_iface_name)) == 0)
		{
			if(it_mapping->is_session_info_updated)
			{
				IPACM_LOG(IPACM_LOG_ERR, "L2tp mapping was added before mapped to vlan return %s.\n", it_mapping->vlan_iface_name);
			}
			else
			{
				AddNatIfaces(data->l2tp_iface_name);
				IPACM_LOG(IPACM_LOG_DEBUG, "Added l2tp iface %s to nat ifaces.\n", data->l2tp_iface_name);
				IPACM_LOG(IPACM_LOG_DEBUG, "L2tp tunnel type %d: Source Port: %d Dest Port: %d\n",
								it_tunnel->tunnel_type, it_tunnel->src_port, it_tunnel->dst_port);
				it_mapping->l2tp_tunnel_id = it_tunnel->l2tp_tunnel_id;
				it_mapping->l2tp_session_id = data->l2tp_session_id;
				it_mapping->tunnel_type = it_tunnel->tunnel_type;
				if (it_mapping->tunnel_type == IPA_L2TP_TUNNEL_UDP)
				{
					it_mapping->src_port = it_tunnel->src_port;
					it_mapping->dst_port = it_tunnel->dst_port;
				}

				memcpy(it_mapping->vlan_iface_ipv6_addr, it_tunnel->src_ipv6_addr, 4*sizeof(uint32_t));
				if(it_vlan != m_vlan_iface.end())
				{
					strlcpy(it_mapping->vlan_iface_name, it_vlan->vlan_iface_name, 
							sizeof(it_mapping->vlan_iface_name));
					it_mapping->vlan_id = it_vlan->vlan_id;
					memcpy(it_mapping->vlan_client_mac, it_vlan->vlan_client_mac[i],
							sizeof(it_mapping->vlan_client_mac));
				}
				memcpy(it_mapping->vlan_client_ipv6_addr, it_tunnel->dst_ipv6_addr,
							sizeof(it_mapping->vlan_client_ipv6_addr));
				it_mapping->is_session_info_updated = true;
				num_ipa_l2tp_session++;
				IPACM_LOG(IPACM_LOG_DEBUG, "Now num l2tp sessions are %d\n", num_ipa_l2tp_session);
				for(it_l2tp_gw = l2tp_session_gw_info.begin(); it_l2tp_gw != l2tp_session_gw_info.end(); it_l2tp_gw++)
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "Route IPv6 address:0x%08x%08x%08x%08x\n", it_l2tp_gw->client_ipv6_gw_addr[0],it_l2tp_gw->client_ipv6_gw_addr[1], it_l2tp_gw->client_ipv6_gw_addr[2],it_l2tp_gw->client_ipv6_gw_addr[3]);
					IPACM_LOG(IPACM_LOG_DEBUG, "client IPv6 address:0x%08x%08x%08x%08x\n", it_l2tp_gw->client_ipv6_addr[0],it_l2tp_gw->client_ipv6_addr[1], it_l2tp_gw->client_ipv6_addr[2],it_l2tp_gw->client_ipv6_addr[3]);
					/* comparing l2tp session peer address is matching with route peer address */
					if(!(memcmp(it_l2tp_gw->client_iface_name, data->l2tp_iface_name, sizeof(IPA_IFACE_NAME_LEN))) &&
					(!(memcmp(it_l2tp_gw->client_ipv6_addr, it_mapping->vlan_client_ipv6_addr, sizeof(it_l2tp_gw->client_ipv6_addr)))))
					{
						IPACM_LOG(IPACM_LOG_DEBUG, "comparing GW and mac info is updating or not\n");
						if(memcmp(it_l2tp_gw->client_mac, &mac_addr, sizeof(mac_addr)) != 0)
						{
							IPACM_LOG(IPACM_LOG_DEBUG, "updating GW and mac info is updating\n");
							memcpy(it_mapping->vlan_client_mac, it_l2tp_gw->client_mac, sizeof(it_mapping->vlan_client_mac));
							memcpy(it_mapping->vlan_client_ipv6_gw_addr, it_l2tp_gw->client_ipv6_gw_addr, sizeof(it_mapping->vlan_client_ipv6_gw_addr));
							break;
																							                 }
					}
					if(it_l2tp_gw == l2tp_session_gw_info.end())
					{
						IPACM_LOG(IPACM_LOG_ERR, "GW info is not populated\n");
					}
				}
			}
			pthread_mutex_unlock(&vlan_l2tp_lock);
			return;
		}
	}

	/* Adding new mapping in the list */
	AddNatIfaces(data->l2tp_iface_name);
	IPACM_LOG(IPACM_LOG_DEBUG, "Add l2tp iface %s to nat ifaces.\n", data->l2tp_iface_name);

	memset(&new_mapping, 0, sizeof(new_mapping));
	strlcpy(new_mapping.l2tp_iface_name, data->l2tp_iface_name,
		sizeof(new_mapping.l2tp_iface_name));
	new_mapping.l2tp_tunnel_id = it_tunnel->l2tp_tunnel_id;
	new_mapping.l2tp_session_id = data->l2tp_session_id;
	memcpy(new_mapping.vlan_iface_ipv6_addr, it_tunnel->src_ipv6_addr,
				4*sizeof(uint32_t));
	if(it_vlan != m_vlan_iface.end())
	{
		strlcpy(new_mapping.vlan_iface_name, it_vlan->vlan_iface_name,
			sizeof(new_mapping.vlan_iface_name));
		new_mapping.vlan_id = it_vlan->vlan_id;
		memcpy(new_mapping.vlan_client_mac, it_vlan->vlan_client_mac[i],
					sizeof(new_mapping.vlan_client_mac));
	}
	memcpy(new_mapping.vlan_client_ipv6_addr, it_tunnel->dst_ipv6_addr,
				sizeof(new_mapping.vlan_client_ipv6_addr));
#ifdef IPA_L2TP_TUNNEL_UDP
	IPACM_LOG(IPACM_LOG_DEBUG, "L2tp tunnel type %d: Source Port: %d Dest Port: %d \n",
	it_tunnel->tunnel_type, it_tunnel->src_port, it_tunnel->dst_port);
	new_mapping.tunnel_type = it_tunnel->tunnel_type;
	if (new_mapping.tunnel_type == IPA_L2TP_TUNNEL_UDP)
	{
		new_mapping.src_port = it_tunnel->src_port;
		new_mapping.dst_port = it_tunnel->dst_port;
	}
#endif
	new_mapping.is_session_info_updated = true;

	for(it_l2tp_gw = l2tp_session_gw_info.begin(); it_l2tp_gw != l2tp_session_gw_info.end(); it_l2tp_gw++)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "Route IPv6 address:0x%08x%08x%08x%08x\n", it_l2tp_gw->client_ipv6_gw_addr[0],it_l2tp_gw->client_ipv6_gw_addr[1], it_l2tp_gw->client_ipv6_gw_addr[2],it_l2tp_gw->client_ipv6_gw_addr[3]);
		IPACM_LOG(IPACM_LOG_DEBUG, "client IPv6 address:0x%08x%08x%08x%08x\n", it_l2tp_gw->client_ipv6_addr[0],it_l2tp_gw->client_ipv6_addr[1], it_l2tp_gw->client_ipv6_addr[2],it_l2tp_gw->client_ipv6_addr[3]);
		/* comparing l2tp session peer address is matching with route peer address */
		if(!(memcmp(it_l2tp_gw->client_iface_name, data->l2tp_iface_name, sizeof(IPA_IFACE_NAME_LEN))) &&
		(!(memcmp(it_l2tp_gw->client_ipv6_addr, new_mapping.vlan_client_ipv6_addr, sizeof(it_l2tp_gw->client_ipv6_addr)))))
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "comparing GW and mac info is updating or not\n");

			if(memcmp(it_l2tp_gw->client_mac, &mac_addr, sizeof(mac_addr)) != 0)
			{

				IPACM_LOG(IPACM_LOG_DEBUG, "updating GW and mac info is updating\n");
				memcpy(new_mapping.vlan_client_mac, it_l2tp_gw->client_mac, sizeof(it_l2tp_gw->client_mac));
				memcpy(new_mapping.vlan_client_ipv6_gw_addr, it_l2tp_gw->client_ipv6_gw_addr, sizeof(new_mapping.vlan_client_ipv6_gw_addr));
				break;
			}
		}
	}
	if(it_l2tp_gw == l2tp_session_gw_info.end())
	{
		IPACM_LOG(IPACM_LOG_ERR, "GW info is not populated\n");
	}

	m_l2tp_vlan_mapping.push_front(new_mapping);
	num_ipa_l2tp_session++;
	IPACM_LOG(IPACM_LOG_DEBUG, "Now num l2tp sessions are %d\n", num_ipa_l2tp_session);
	pthread_mutex_unlock(&vlan_l2tp_lock);

	return;
}

void IPACM_Config::remove_l2tp_vlan_pdn_mapping()
{
	list<l2tp_vlan_mapping_info>::iterator it;
	ipacm_event_route_vlan *vlan_data;
	ipacm_cmd_q_data vlan_down_evt;
	if(pthread_mutex_lock(&vlan_l2tp_lock) != 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to lock the mutex\n");
		return;
	}
	for(it = m_l2tp_vlan_mapping.begin(); it != m_l2tp_vlan_mapping.end(); it++)
	{
		if (it->l2tp_bridge_vlan_id != 0)
		{
			vlan_data = (ipacm_event_route_vlan *)malloc(sizeof(ipacm_event_route_vlan));
			if(vlan_data == NULL)
			{
				IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate memory.\n");
				pthread_mutex_unlock(&vlan_l2tp_lock);
				return;
			}
			memset(vlan_data, 0, sizeof(ipacm_event_route_vlan));
			memset(&vlan_down_evt, 0, sizeof(ipacm_cmd_q_data));
			vlan_data->VlanID = it->l2tp_bridge_vlan_id;
			vlan_down_evt.evt_data = vlan_data;
			vlan_down_evt.event = IPA_ROUTE_DEL_L2TP_VLAN_EVENT;
			IPACM_LOG(IPACM_LOG_DEBUG, "Posting event %s with vlan_id: %d\n",
			IPACM_Iface::ipacmcfg->getEventName(vlan_down_evt.event), vlan_data->VlanID);
			IPACM_EvtDispatcher::PostEvt(&vlan_down_evt);
		}
	}
	pthread_mutex_unlock(&vlan_l2tp_lock);
}

void IPACM_Config::del_l2tp_vlan_mapping(l2tp_session_info *data)
{
	list<l2tp_vlan_mapping_info>::iterator it;
	uint16_t l2tp_bridge_vlan = 0;

	if(pthread_mutex_lock(&vlan_l2tp_lock) != 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to lock the mutex\n");
		return;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "L2tp iface: %s session id: %d\n",
		data->l2tp_iface_name, data->l2tp_session_id);
	for(it = m_l2tp_vlan_mapping.begin(); it != m_l2tp_vlan_mapping.end(); it++)
	{
		if(strncmp(data->l2tp_iface_name, it->l2tp_iface_name,
			sizeof(data->l2tp_iface_name)) == 0)
		{
			l2tp_bridge_vlan = it->l2tp_bridge_vlan_id;
			m_l2tp_vlan_mapping.erase(it);
			DelNatIfaces(data->l2tp_iface_name);
			if(num_ipa_l2tp_session > 0)
			{
				num_ipa_l2tp_session--;
			}
			IPACM_LOG(IPACM_LOG_DEBUG, "Del l2tp iface %s to nat ifaces, Now num l2tp sessions %d\n", 
					data->l2tp_iface_name, num_ipa_l2tp_session);
			break;
		}
	}
	pthread_mutex_unlock(&vlan_l2tp_lock);
	if (IPACM_Iface::ipacmcfg->ipacm_mpdn_enable == TRUE && l2tp_bridge_vlan != 0)
	{
		ipacm_event_route_vlan *vlan_data;
		ipacm_cmd_q_data vlan_down_evt;

		vlan_data = (ipacm_event_route_vlan *)malloc(sizeof(ipacm_event_route_vlan));
		if(vlan_data == NULL)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate memory.\n");
			return;
		}
		memset(vlan_data, 0, sizeof(ipacm_event_route_vlan));

		vlan_data->VlanID = l2tp_bridge_vlan;

		vlan_down_evt.evt_data = vlan_data;
		vlan_down_evt.event = IPA_ROUTE_DEL_L2TP_VLAN_EVENT;

		IPACM_LOG(IPACM_LOG_DEBUG, "Posting event %s with vlan_id: %d\n",
			IPACM_Iface::ipacmcfg->getEventName(vlan_down_evt.event), vlan_data->VlanID);
		IPACM_EvtDispatcher::PostEvt(&vlan_down_evt);
	}
	return;
}

int IPACM_Config::get_vlan_l2tp_mapping(char *client_iface, l2tp_vlan_mapping_info& info)
{
	list<l2tp_vlan_mapping_info>::iterator it_mapping;

	if(pthread_mutex_lock(&vlan_l2tp_lock) != 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to lock the mutex\n");
		return IPACM_FAILURE;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "Incoming client iface name: %s\n", client_iface);

	for(it_mapping = m_l2tp_vlan_mapping.begin(); it_mapping != m_l2tp_vlan_mapping.end(); it_mapping++)
	{
		if(strncmp(client_iface, it_mapping->l2tp_iface_name,
			strlen(client_iface)) == 0)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Found vlan-l2tp mapping.\n");
			info = *it_mapping;
			pthread_mutex_unlock(&vlan_l2tp_lock);
			return IPACM_SUCCESS;
		}
	}

	pthread_mutex_unlock(&vlan_l2tp_lock);
	return IPACM_FAILURE;
}

/* check if client iface is l2tp iface */
bool IPACM_Config::check_l2tp_iface(const char *client_iface)
{
	list<l2tp_vlan_mapping_info>::iterator it_mapping;

	if(pthread_mutex_lock(&vlan_l2tp_lock) != 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to lock the mutex\n");
		return IPACM_FAILURE;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "Incoming client iface name: %s\n", client_iface);

	for(it_mapping = m_l2tp_vlan_mapping.begin(); it_mapping != m_l2tp_vlan_mapping.end(); it_mapping++)
	{
		if(strncmp(client_iface, it_mapping->l2tp_iface_name,
			strlen(client_iface)) == 0)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Matched l2tp iface.\n");
			pthread_mutex_unlock(&vlan_l2tp_lock);
			return true;
		}
	}

	/* To handle the case if del vlan l2tp IOCTL from QCMAP received before DELNEIGH on phy or Bridge iface */
	if(strncmp(client_iface, "l2tp", 4) == 0)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "This is l2tp iface.\n");
		pthread_mutex_unlock(&vlan_l2tp_lock);
		return true;
	}

	pthread_mutex_unlock(&vlan_l2tp_lock);
	return false;
}

#ifdef IPA_L2TP_TUNNEL_UDP
/* add l2tp bridge dummy vlan mapping*/
void IPACM_Config::add_l2tp_dummy_vlan_mapping(const char *bridge_iface, const char* l2tp_client_iface, int bridge_if_index)
{
	list<l2tp_vlan_mapping_info>::iterator it_mapping;

	if(pthread_mutex_lock(&vlan_l2tp_lock) != 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to lock the mutex\n");
		return;
	}

	for(it_mapping = m_l2tp_vlan_mapping.begin(); it_mapping != m_l2tp_vlan_mapping.end(); it_mapping++)
	{
		if(strncmp(l2tp_client_iface, it_mapping->l2tp_iface_name,
			strlen(l2tp_client_iface)) == 0)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Found vlan-l2tp mapping for iface %s, checking bridge vlan info\n",
				l2tp_client_iface);
			strlcpy(it_mapping->l2tp_bridge_iface_name, bridge_iface, IF_NAME_LEN);
			/* Each l2tp session have seperate bridge */
			it_mapping->l2tp_bridge_vlan_id = DUMMY_VLAN_ID_BASE + bridge_if_index;
			IPACM_LOG(IPACM_LOG_DEBUG, "Assigned l2tp iface %s, vlan id %d\n", it_mapping->l2tp_iface_name,
				it_mapping->l2tp_bridge_vlan_id);
			break;
		}
	}

	pthread_mutex_unlock(&vlan_l2tp_lock);
	return;

}

void IPACM_Config::add_l2tp_tunnel_info(l2tp_tunnel_info * data)
{
	list<l2tp_tunnel_info>::iterator it_tunnel;
	l2tp_tunnel_info new_tunnel;

	memset(&new_tunnel, 0, sizeof(new_tunnel));
	if(pthread_mutex_lock(&vlan_l2tp_lock) != 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to lock the mutex\n");
		return;
	}

	if(num_ipa_l2tp_tunnel > MAX_L2TP_TUNNEL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Max %d l2tp tunnel already\n", num_ipa_l2tp_tunnel);
		pthread_mutex_unlock(&vlan_l2tp_lock);
		return;
	}
	/* Add in tunnel list */
	for(it_tunnel = l2tp_tunnels.begin(); it_tunnel != l2tp_tunnels.end(); it_tunnel++)
	{
		if(it_tunnel->l2tp_tunnel_id == data->l2tp_tunnel_id)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "tunnel info already exist\n");
			pthread_mutex_unlock(&vlan_l2tp_lock);
			return;
		}
	}
	new_tunnel = *data;
	l2tp_tunnels.push_front(new_tunnel);
	num_ipa_l2tp_tunnel++;
	IPACM_LOG(IPACM_LOG_DEBUG, "Now num of l2tp tunnel are %d\n", num_ipa_l2tp_tunnel);
	pthread_mutex_unlock(&vlan_l2tp_lock);
	return;
}

void IPACM_Config::del_l2tp_tunnel_info(uint32_t tunnel_id)
{
	list<l2tp_tunnel_info>::iterator it_tunnel;
	list<l2tp_vlan_mapping_info>::iterator it;
	uint16_t l2tp_bridge_vlan = 0;

	if (pthread_mutex_lock(&vlan_l2tp_lock) != 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to lock the mutex\n");
		return;
	}

	/* ----------------------------------------------------------------
	 *   - Save l2tp_iface_name into a local buffer BEFORE erase().
	 *     Accessing it->l2tp_iface_name after erase() is use-after-erase
	 *     (UB) — the iterator is invalidated the moment erase() returns.
	 *   - Use the return value of erase() as the next valid iterator.
	 *     The old `it--` after erase() was also UB on an invalidated it.
	 *   - Only call ++it in the else-branch; never in the for-header.
	 * ---------------------------------------------------------------- */
	for (it = m_l2tp_vlan_mapping.begin(); it != m_l2tp_vlan_mapping.end(); )
	{
		l2tp_bridge_vlan = 0;

		if (it->l2tp_tunnel_id == tunnel_id)
		{
			/* Save everything we need BEFORE the iterator is invalidated */
			l2tp_bridge_vlan = it->l2tp_bridge_vlan_id;

			char saved_iface_name[IPA_IFACE_NAME_LEN];
			strlcpy(saved_iface_name, it->l2tp_iface_name, sizeof(saved_iface_name));

			/* erase() returns the next valid iterator — no it-- needed */
			it = m_l2tp_vlan_mapping.erase(it);

			/* Safe: using saved copy, not the now-dead iterator */
			DelNatIfaces(saved_iface_name);

			if (num_ipa_l2tp_session > 0)
			{
				num_ipa_l2tp_session--;
			}

			IPACM_LOG(IPACM_LOG_DEBUG, "Del l2tp iface %s from nat ifaces, Now num l2tp sessions %d\n",
				saved_iface_name, num_ipa_l2tp_session);
		}
		else
		{
			++it;   /* Only advance when NOT erasing */
		}

		/* Vlan event dispatch uses l2tp_bridge_vlan captured above (safe) */
		if (IPACM_Iface::ipacmcfg->ipacm_mpdn_enable == TRUE && l2tp_bridge_vlan != 0)
		{
			ipacm_event_route_vlan *vlan_data;
			ipacm_cmd_q_data vlan_down_evt;

			vlan_data = (ipacm_event_route_vlan *)malloc(sizeof(ipacm_event_route_vlan));
			if (vlan_data == NULL)
			{
				IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate memory.\n");
				pthread_mutex_unlock(&vlan_l2tp_lock);
				return;
			}
			memset(vlan_data, 0, sizeof(ipacm_event_route_vlan));

			vlan_data->VlanID = l2tp_bridge_vlan;

			vlan_down_evt.evt_data = vlan_data;
			vlan_down_evt.event = IPA_ROUTE_DEL_L2TP_VLAN_EVENT;

			IPACM_LOG(IPACM_LOG_DEBUG, "Posting event %s with vlan_id: %d\n",
				IPACM_Iface::ipacmcfg->getEventName(vlan_down_evt.event),
				vlan_data->VlanID);
			IPACM_EvtDispatcher::PostEvt(&vlan_down_evt);
		}
	}

	/* ----------------------------------------------------------------
	 *   - it_tunnel-- after erase(it_tunnel) is the same UB —
	 *     the iterator is dead. Replaced with erase() return value.
	 *   - Only advance with ++it_tunnel in the else-branch.
	 *   - Since we return immediately after the match, the reassigned
	 *     iterator from erase() is never used, but the pattern is kept
	 *     correct for safety and consistency.
	 * ---------------------------------------------------------------- */
	for (it_tunnel = l2tp_tunnels.begin(); it_tunnel != l2tp_tunnels.end(); )
	{
		if (it_tunnel->l2tp_tunnel_id == tunnel_id)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "found tunnel with id %d\n", tunnel_id);

			/* erase() return value captured — no it_tunnel-- needed */
			it_tunnel = l2tp_tunnels.erase(it_tunnel);

			if (num_ipa_l2tp_tunnel > 0)
			{
				num_ipa_l2tp_tunnel--;
			}

			IPACM_LOG(IPACM_LOG_DEBUG, "Now num l2tp tunnels are %d\n", num_ipa_l2tp_tunnel);
			pthread_mutex_unlock(&vlan_l2tp_lock);
			return;
		}
		else
		{
			++it_tunnel;
		}
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "tunnel with id %d not found\n", tunnel_id);
	pthread_mutex_unlock(&vlan_l2tp_lock);
}


/* check if vlan id is l2tp bridge dummy vlan id */
bool IPACM_Config::check_l2tp_bridge_vlan_id(uint32_t vlan_id)
{
	list<l2tp_vlan_mapping_info>::iterator it_mapping;

	if(pthread_mutex_lock(&vlan_l2tp_lock) != 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to lock the mutex\n");
		return IPACM_FAILURE;
	}

	for(it_mapping = m_l2tp_vlan_mapping.begin(); it_mapping != m_l2tp_vlan_mapping.end(); it_mapping++)
	{
		if(it_mapping->l2tp_bridge_vlan_id == vlan_id)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Matched l2tp bridge vlan id %d with l2tp iface %s.\n",it_mapping->l2tp_bridge_vlan_id,
				it_mapping->l2tp_iface_name);
			pthread_mutex_unlock(&vlan_l2tp_lock);
			return true;
		}
	}

	pthread_mutex_unlock(&vlan_l2tp_lock);
	return false;
}

/* get l2tp vlan mapping info using dummy vlan id */
int IPACM_Config::get_l2tp_mapping_by_bridge_vlan_id(uint32_t vlan_id, l2tp_vlan_mapping_info& info)
{
	list<l2tp_vlan_mapping_info>::iterator it_mapping;

	if(pthread_mutex_lock(&vlan_l2tp_lock) != 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to lock the mutex\n");
		return IPACM_FAILURE;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "Incoming client vlan id: %d\n", vlan_id);

	for(it_mapping = m_l2tp_vlan_mapping.begin(); it_mapping != m_l2tp_vlan_mapping.end(); it_mapping++)
	{
		if(vlan_id == it_mapping->l2tp_bridge_vlan_id)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Found vlan-l2tp mapping for l2tp bridge vlan id %d with l2tp iface %s.\n",
				vlan_id, it_mapping->l2tp_iface_name);
			info = *it_mapping;
			pthread_mutex_unlock(&vlan_l2tp_lock);
			return IPACM_SUCCESS;
		}
	}

	pthread_mutex_unlock(&vlan_l2tp_lock);
	return IPACM_FAILURE;
}

/* add l2tp iface MTU */
void IPACM_Config::add_l2tp_mtu_info(uint16_t mtu , char* iface_name)
{
	list<l2tp_vlan_mapping_info>::iterator it_mapping;
	l2tp_vlan_mapping_info new_mapping;

	if(pthread_mutex_lock(&vlan_l2tp_lock) != 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to lock the mutex\n");
		return;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "Iface:%s, MTU:%d\n", iface_name, mtu);
	for(it_mapping = m_l2tp_vlan_mapping.begin(); it_mapping != m_l2tp_vlan_mapping.end(); it_mapping++)
	{
		if(strncmp(iface_name, it_mapping->l2tp_iface_name,
			sizeof(iface_name)) == 0)
		{
			it_mapping->mtu = mtu;
			pthread_mutex_unlock(&vlan_l2tp_lock);
			return;
		}
	}
	memset(&new_mapping, 0, sizeof(new_mapping));
	strlcpy(new_mapping.l2tp_iface_name, iface_name,
		sizeof(new_mapping.l2tp_iface_name));
	new_mapping.mtu = mtu;
	new_mapping.is_session_info_updated = false;
	m_l2tp_vlan_mapping.push_front(new_mapping);
	pthread_mutex_unlock(&vlan_l2tp_lock);
	return;
}

#endif
#endif
/* Add dummy vlan mapping for the non vlan clients on on-demand bridge*/
void IPACM_Config::add_dummy_vlan_mapping(char *bridge_iface, char* client_iface, int if_index)
{
	int ent_exist = 0;
	ipa_vlan_iface_info vlan_info;
	uint16_t vlan_id;
	uint8_t priority = 0;

	if(IPACM_Iface::ipacmcfg->is_added_vlan_iface(client_iface))
	{

#ifdef IPA_VLAN_PRIORITY
		IPACM_Iface::ipacmcfg->get_vlan_id(client_iface, &vlan_id, &priority);
#else
		IPACM_Iface::ipacmcfg->get_vlan_id(client_iface, &vlan_id);
#endif

		if(strncmp(bridge_iface, BRIDGE_0, IF_NAME_LEN) == 0)
		{
			/* If existing vlan is found but the bridge iface
			 * is now which is brigde 0 then
			 * we need to delete the mapping
			 */
			IPACM_LOG(IPACM_LOG_DEBUG, "Existing Non-Vlan Client %s now moved back to bridge : %s. Deleting from vlan list\n", client_iface, bridge_iface);
			memset(&vlan_info, 0, sizeof(vlan_info));
			strlcpy(vlan_info.name, client_iface, sizeof(vlan_info.name));
			vlan_info.vlan_id = vlan_id;
			vlan_info.priority = priority;
			IPACM_Iface::ipacmcfg->del_vlan_iface(&vlan_info);
		}
		else
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Existing Non-Vlan Client %s now moved to bridge %s Dummy vlan-Id %d\n", client_iface,
					bridge_iface, vlan_id);
		}
		ent_exist = 1;
	}

	if(!ent_exist)
	{
		if(strncmp(bridge_iface, BRIDGE_0, IF_NAME_LEN) == 0)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Neigh recevied for bridge0 client...Ignoring!\n");
		}
		else
		{
			/* When ent_exist is 0 then it means
			 * there is no entry in non vlan iface list
			 * if ent_exist is  1 then it means non
			 * iface list contains iface.
			 */
			memset(&vlan_info, 0, sizeof(vlan_info));
			strlcpy(vlan_info.name, client_iface, sizeof(vlan_info.name));
			vlan_info.vlan_id = DUMMY_VLAN_ID_BASE + if_index;
			vlan_info.vlan_interface_index = if_index;
			IPACM_Iface::ipacmcfg->add_vlan_iface(&vlan_info);
			IPACM_LOG(IPACM_LOG_DEBUG, "New Non-Vlan Mapping Created for %s with VID %d\n", vlan_info.name, vlan_info.vlan_id);
		}
	}

	return;
}

/* Add dummy vlan mapping for the non vlan clients on on-demand bridge*/
void IPACM_Config::del_dummy_vlan_mapping(char *bridge_iface, char* client_iface, int if_index)
{
	ipa_vlan_iface_info vlan_info;

	if(IPACM_Iface::ipacmcfg->is_added_vlan_iface(client_iface))
	{
		if(strncmp(bridge_iface, BRIDGE_0, IF_NAME_LEN) != 0)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Found dummy mapping for : %s with vid : %d. Deleting from vlan list\n", client_iface, DUMMY_VLAN_ID_BASE + if_index);
			memset(&vlan_info, 0, sizeof(vlan_info));
			strlcpy(vlan_info.name, client_iface, sizeof(vlan_info.name));
			vlan_info.vlan_id = DUMMY_VLAN_ID_BASE + if_index;
			vlan_info.vlan_interface_index = if_index;
			IPACM_Iface::ipacmcfg->del_vlan_iface(&vlan_info);
		}
	}

	return;
}

bool IPACM_Config::is_dummy_VID(uint16_t vid)
{
	if(vid > DUMMY_VLAN_ID_BASE)
		return true;

	return false;
}

#if defined(FEATURE_SOCKSv5) && defined (IPA_SOCKV5_EVENT_MAX)
void IPACM_Config::update_socksv5_client_v6_addr(uint32_t* ipv6_addr)
{
	IPACM_Iface::ipacmcfg->socksv5_client_v6_addr[0] = ipv6_addr[0];
	IPACM_Iface::ipacmcfg->socksv5_client_v6_addr[1] = ipv6_addr[1];
	IPACM_Iface::ipacmcfg->socksv5_client_v6_addr[2] = ipv6_addr[2];
	IPACM_Iface::ipacmcfg->socksv5_client_v6_addr[3] = ipv6_addr[3];
	IPACM_LOG(IPACM_LOG_DEBUG, "socksv5_client_v6_addr addr:0x%x:%x:%x:%x\n",
		IPACM_Iface::ipacmcfg->socksv5_client_v6_addr[0],
		IPACM_Iface::ipacmcfg->socksv5_client_v6_addr[1],
		IPACM_Iface::ipacmcfg->socksv5_client_v6_addr[2],
		IPACM_Iface::ipacmcfg->socksv5_client_v6_addr[3]);
	return ;
}

void IPACM_Config::add_socksv5_conn(ipa_socksv5_msg *add_socksv5_info)
{
	list<socksv5_conn_info>::iterator it_mapping;
	socksv5_conn_info new_mapping;
	int i = 0;
	bool SendVlanPDNUpEvent = true;
	int pdn_ipv6_in_use_temp = 0;

	if(pthread_mutex_lock(&socksv5_lock) != 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to lock the mutex\n");
		return;
	}

	/* print the info */
	if(add_socksv5_info->ul_in.ip_type == IPA_IP_v4)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "ul-in: ipv4 src:0x%X dst:0x%X\n",
		add_socksv5_info->ul_in.ipv4_src,
		add_socksv5_info->ul_in.ipv4_dst);
	}
	else
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "ul-in: ipv6 src address: 0x%x:%x:%x:%x\n",
		add_socksv5_info->ul_in.ipv6_src[0],
		add_socksv5_info->ul_in.ipv6_src[1],
		add_socksv5_info->ul_in.ipv6_src[2],
		add_socksv5_info->ul_in.ipv6_src[3]);
		IPACM_LOG(IPACM_LOG_DEBUG, "ul-in: ipv6 dst address: 0x%x:%x:%x:%x\n",
		add_socksv5_info->ul_in.ipv6_dst[0],
		add_socksv5_info->ul_in.ipv6_dst[1],
		add_socksv5_info->ul_in.ipv6_dst[2],
		add_socksv5_info->ul_in.ipv6_dst[3]);
	}
	IPACM_LOG(IPACM_LOG_DEBUG, "ul-in: src_port:%d dst_port:%d\n",
		add_socksv5_info->ul_in.src_port,
		add_socksv5_info->ul_in.dst_port);
	/* print the info */
	if(add_socksv5_info->dl_in.ip_type == IPA_IP_v4)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "dl-in: ipv4 src:0x%X dst:0x%X\n",
		add_socksv5_info->dl_in.ipv4_src,
		add_socksv5_info->dl_in.ipv4_dst);
	}
	else
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "dl-in: ipv6 src address: 0x%x:%x:%x:%x\n",
		add_socksv5_info->dl_in.ipv6_src[0],
		add_socksv5_info->dl_in.ipv6_src[1],
		add_socksv5_info->dl_in.ipv6_src[2],
		add_socksv5_info->dl_in.ipv6_src[3]);
		IPACM_LOG(IPACM_LOG_DEBUG, "dl-in: ipv6 dst address: 0x%x:%x:%x:%x\n",
		add_socksv5_info->dl_in.ipv6_dst[0],
		add_socksv5_info->dl_in.ipv6_dst[1],
		add_socksv5_info->dl_in.ipv6_dst[2],
		add_socksv5_info->dl_in.ipv6_dst[3]);
	}
	IPACM_LOG(IPACM_LOG_DEBUG, "dl-in: src_port:%d dst_port:%d\n",
		add_socksv5_info->dl_in.src_port,
		add_socksv5_info->dl_in.dst_port);

	IPACM_LOG(IPACM_LOG_DEBUG, "handle %d \n", add_socksv5_info->handle);

	/* check connection existed or not */
	for(it_mapping = socksv5_conn.begin(); it_mapping != socksv5_conn.end(); it_mapping++)
	{
		if(add_socksv5_info->dl_in.ip_type == IPA_IP_MAX)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Invalid entry \n");
			goto fail;
		}
		else if(add_socksv5_info->dl_in.ip_type == IPA_IP_v4)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "compare: ipv4 add_socksv5_info:0x%X it_mapping:0x%X\n",
				add_socksv5_info->dl_in.ipv4_dst,
				it_mapping->conn_info.dl_in.ipv4_dst);
			if (add_socksv5_info->dl_in.ipv4_dst == it_mapping->conn_info.dl_in.ipv4_dst)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, " ipv4 same dst address\n");
				/* see this dst-ipv4 already */
				if ((add_socksv5_info->dl_in.ipv4_src == it_mapping->conn_info.dl_in.ipv4_src) &&
					(add_socksv5_info->dl_in.src_port == it_mapping->conn_info.dl_in.src_port) &&
					(add_socksv5_info->dl_in.dst_port == it_mapping->conn_info.dl_in.dst_port))
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "This connection was added before with index %d\n",
						it_mapping->conn_info.dl_in.index);
					goto fail;
				}
			}
		}
		else
		{
			if ((add_socksv5_info->dl_in.ipv6_src[0] == it_mapping->conn_info.dl_in.ipv6_src[0]) &&
				(add_socksv5_info->dl_in.ipv6_src[1] == it_mapping->conn_info.dl_in.ipv6_src[1]) &&
				(add_socksv5_info->dl_in.ipv6_src[2] == it_mapping->conn_info.dl_in.ipv6_src[2]) &&
				(add_socksv5_info->dl_in.ipv6_src[3] == it_mapping->conn_info.dl_in.ipv6_src[3]) &&
				(add_socksv5_info->dl_in.ipv6_dst[0] == it_mapping->conn_info.dl_in.ipv6_dst[0]) &&
				(add_socksv5_info->dl_in.ipv6_dst[1] == it_mapping->conn_info.dl_in.ipv6_dst[1]) &&
				(add_socksv5_info->dl_in.ipv6_dst[2] == it_mapping->conn_info.dl_in.ipv6_dst[2]) &&
				(add_socksv5_info->dl_in.ipv6_dst[3] == it_mapping->conn_info.dl_in.ipv6_dst[3]))
			{
				if ((add_socksv5_info->dl_in.src_port == it_mapping->conn_info.dl_in.src_port) &&
					(add_socksv5_info->dl_in.dst_port == it_mapping->conn_info.dl_in.dst_port))
				{
						IPACM_LOG(IPACM_LOG_WARN, "This connection was added before with index %d\n",
						it_mapping->conn_info.dl_in.index);
						goto fail;
				}
			}
		}
	}
	/* send vlan-pdn up */
	if (add_socksv5_info->dl_in.ip_type == IPA_IP_v4) {
		for ( i=0; i < socksv5_v4_pdn;i++)
		{
			if (add_socksv5_info->dl_in.ipv4_dst == pdn_ipv4[i])
			{
				IPACM_LOG(IPACM_LOG_WARN, " PDN enry %d already added for 0x%X \n",
				i, add_socksv5_info->dl_in.ipv4_dst);
				SendVlanPDNUpEvent = false;
				break;
			}
		}
	}
	else if (add_socksv5_info->dl_in.ip_type == IPA_IP_v6)
	{
		for (i=0; i < socksv5_v6_pdn; i++)
		{
			if ((add_socksv5_info->dl_in.ipv6_dst[0] == pdn_ipv6[i][0])
				&& (add_socksv5_info->dl_in.ipv6_dst[1] == pdn_ipv6[i][1]))
			{
				IPACM_LOG(IPACM_LOG_WARN, " PDN enry %d already add for prefix:0x%X:0x%X \n",
				i, add_socksv5_info->dl_in.ipv6_dst[0],
				add_socksv5_info->dl_in.ipv6_dst[1]);
				SendVlanPDNUpEvent = false;
				/* update the ipv6 */
				pdn_ipv6[i][2] = add_socksv5_info->dl_in.ipv6_dst[2];
				pdn_ipv6[i][3] = add_socksv5_info->dl_in.ipv6_dst[3];
				/* increase v6 in_use ref count */
				pdn_ipv6_in_use[i]++;
				break;
			}
		}
	}

	if (SendVlanPDNUpEvent == true)
	{
		/* check if reaching max, or cache it */
		if (add_socksv5_info->dl_in.ip_type == IPA_IP_v4)
		{
			if (socksv5_v4_pdn < IPA_MAX_NUM_HW_PDNS)
			{
				pdn_ipv4[socksv5_v4_pdn] = add_socksv5_info->dl_in.ipv4_dst;
				post_socksv5_add_vlan_evt(IPA_IP_v4, add_socksv5_info->dl_in.ipv4_dst, NULL);
				IPACM_LOG(IPACM_LOG_INFO, " ADD 0x%X to PDN entry %d, total %d\n",
				add_socksv5_info->dl_in.ipv4_dst, socksv5_v4_pdn, socksv5_v4_pdn+1);
				socksv5_v4_pdn++;
			}
			else
			{
				IPACM_LOG(IPACM_LOG_ERR, "This connection exceed max pdn support %d \n",
					IPA_MAX_NUM_HW_PDNS);
					goto fail;
			}
		}
		else if (add_socksv5_info->dl_in.ip_type == IPA_IP_v6)
		{
			if (socksv5_v6_pdn < IPA_MAX_NUM_HW_PDNS)
			{
				pdn_ipv6[socksv5_v6_pdn][0] = add_socksv5_info->dl_in.ipv6_dst[0];
				pdn_ipv6[socksv5_v6_pdn][1] = add_socksv5_info->dl_in.ipv6_dst[1];
				pdn_ipv6[socksv5_v6_pdn][2] = add_socksv5_info->dl_in.ipv6_dst[2];
				pdn_ipv6[socksv5_v6_pdn][3] = add_socksv5_info->dl_in.ipv6_dst[3];
				post_socksv5_add_vlan_evt(IPA_IP_v6, NULL, add_socksv5_info->dl_in.ipv6_dst);
				IPACM_LOG(IPACM_LOG_INFO, " ADD 0x%X:%X to PDN entry %d, total %d\n",
				add_socksv5_info->dl_in.ipv6_dst[0],
				add_socksv5_info->dl_in.ipv6_dst[1],
				socksv5_v6_pdn, socksv5_v6_pdn+1);
				/* start to use this ipv6 */
				pdn_ipv6_in_use[socksv5_v6_pdn] = 1;
				socksv5_v6_pdn++;
			}
			else
			{
				IPACM_LOG(IPACM_LOG_ERR, "This connection exceed max pdn support %d \n",
					IPA_MAX_NUM_HW_PDNS);
					goto fail;
			}
		}
	}

	/* Insert to the list*/
	memset(&new_mapping, 0, sizeof(new_mapping));
	memcpy(&new_mapping.conn_info, add_socksv5_info, sizeof(new_mapping.conn_info));

	IPACM_LOG(IPACM_LOG_DEBUG, "ipv4 0x%X\n",
				new_mapping.conn_info.dl_in.ipv4_dst);

	socksv5_conn.push_front(new_mapping);

	/* push event for v6-ct to add the entry */
	post_socksv5_evt(add_socksv5_info, true);

	/* update the total_pdn_ipv6_in_use */
	for (i=0; i < socksv5_v6_pdn; i++)
	{
		if (pdn_ipv6_in_use[i] > 0)
		{
			pdn_ipv6_in_use_temp ++;
			IPACM_LOG(IPACM_LOG_DEBUG, " pdn_ipv6_in_use entry %d, ref %d, total %d\n", i, pdn_ipv6_in_use[i], pdn_ipv6_in_use_temp);
		}
	}

	/* if pdn_ipv6_in_use_temp != total_pdn_ipv6_in_use */
	if (pdn_ipv6_in_use_temp > total_pdn_ipv6_in_use)
	{
		IPACM_LOG(IPACM_LOG_INFO, " have new ipv6-socksv5: old %d, new %d\n",total_pdn_ipv6_in_use, pdn_ipv6_in_use_temp);
		total_pdn_ipv6_in_use = pdn_ipv6_in_use_temp;
		/* send v6-update event */
		post_socksv5_v6_evt();
	}

fail:
	pthread_mutex_unlock(&socksv5_lock);
	return;
}


void IPACM_Config::del_socksv5_conn(uint32_t *socksv5_handle)
{
	list<socksv5_conn_info>::iterator it_mapping;
	int i = 0;
	int pdn_ipv6_in_use_temp = 0;

	/* print the info */
	IPACM_LOG(IPACM_LOG_DEBUG, "deleting the socksv5 conn handle %d\n",
		*socksv5_handle);

	if(pthread_mutex_lock(&socksv5_lock) != 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to lock the mutex\n");
		return;
	}

	/* find the entry and clean up*/
	for(it_mapping = socksv5_conn.begin(); it_mapping != socksv5_conn.end(); it_mapping++)
	{
		if(it_mapping->conn_info.handle == *socksv5_handle)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Found the handle matched (%d)\n",
				it_mapping->conn_info.handle);

			/* decrease v6 in_use ref count */
			if (it_mapping->conn_info.dl_in.ip_type == IPA_IP_v6)
			{
				for (i=0; i < socksv5_v6_pdn; i++)
				{
					if ((it_mapping->conn_info.dl_in.ipv6_dst[0] == pdn_ipv6[i][0])
						&& (it_mapping->conn_info.dl_in.ipv6_dst[1] == pdn_ipv6[i][1]))
					{
						IPACM_LOG(IPACM_LOG_DEBUG, " PDN enry %d found for prefix:0x%X:0x%X \n",
						i, it_mapping->conn_info.dl_in.ipv6_dst[0],
						it_mapping->conn_info.dl_in.ipv6_dst[1]);
						if (pdn_ipv6_in_use[i] > 0)
						{
							pdn_ipv6_in_use[i]--;
							IPACM_LOG(IPACM_LOG_DEBUG, "update pdn_ipv6_in_use, entry %d, number %d \n",
								i, pdn_ipv6_in_use[i]);
						}
						else
						{
							IPACM_LOG(IPACM_LOG_ERR, "Potential negative pdn_ipv6_in_use, entry %d, number %d \n",
								i, pdn_ipv6_in_use[i]);
						}
						break;
					}
				}
			}

			/* push event for v6-ct to delete the entry */
			post_socksv5_evt(&(it_mapping->conn_info), false);
			socksv5_conn.erase(it_mapping);
			break;
		}
	}

	/* update the total_pdn_ipv6_in_use */
	for (i=0; i < socksv5_v6_pdn; i++)
	{
		if (pdn_ipv6_in_use[i] > 0)
		{
			pdn_ipv6_in_use_temp ++;
			IPACM_LOG(IPACM_LOG_DEBUG, " pdn_ipv6_in_use entry %d, ref %d, total %d\n", i, pdn_ipv6_in_use[i], pdn_ipv6_in_use_temp);
		}
	}
	/* if pdn_ipv6_in_use_temp != total_pdn_ipv6_in_use */
	if (pdn_ipv6_in_use_temp < total_pdn_ipv6_in_use)
	{
		IPACM_LOG(IPACM_LOG_INFO, " have new ipv6-socksv5: old %d, new %d\n",total_pdn_ipv6_in_use, pdn_ipv6_in_use_temp);
		total_pdn_ipv6_in_use = pdn_ipv6_in_use_temp;
		/* send v6-update event */
		post_socksv5_v6_evt();
	}

	if (it_mapping == socksv5_conn.end())
	{
		IPACM_LOG(IPACM_LOG_ERR, "Can't find the matched socksv5_conn!\n");
	}

	pthread_mutex_unlock(&socksv5_lock);
	return;
}

void IPACM_Config::add_mux_id_mapping(rmnet_mux_id_info *add_mux_id_info)
{
	list<rmnet_mux_id_info>::iterator it_mapping;
	rmnet_mux_id_info new_mapping;

	/* print the info */
	if (!add_mux_id_info)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "add_mux_id_info is NULL\n");
		return;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "adding the muxd name %s, addr 0x%X mudxd %d\n",
		add_mux_id_info->iface_name,
		add_mux_id_info->ipv4_addr,
		add_mux_id_info->mux_id);

	/* check entry existed or not */
	for(it_mapping = mux_id_mapping.begin(); it_mapping != mux_id_mapping.end(); it_mapping++)
	{

		if (add_mux_id_info->ipv4_addr == it_mapping->ipv4_addr)
		{
			IPACM_LOG(IPACM_LOG_ERR, "This qmuxd mapping was added before with muxd %d\n",
			it_mapping->mux_id);
			goto fail;
		}
	}

	/* Insert to the list*/
	memset(&new_mapping, 0, sizeof(new_mapping));
	memcpy(&new_mapping, add_mux_id_info, sizeof(new_mapping));

	IPACM_LOG(IPACM_LOG_DEBUG, "ipv4 0x%X map to muxd:0x%d\n",
				new_mapping.ipv4_addr,
				new_mapping.mux_id);

	mux_id_mapping.push_front(new_mapping);

fail:
	return;
}

void IPACM_Config::del_mux_id_mapping(rmnet_mux_id_info *del_mux_id_info)
{
	list<rmnet_mux_id_info>::iterator it_mapping;

	/* print the info */
	if (!del_mux_id_info)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "del_mux_id_info is NULL\n");
		return;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "Removing the muxd name %s, addr 0x%X mudxd %d\n",
		del_mux_id_info->iface_name,
		del_mux_id_info->ipv4_addr,
		del_mux_id_info->mux_id);

	/* check entry exist */
	for(it_mapping = mux_id_mapping.begin(); it_mapping != mux_id_mapping.end(); it_mapping++)
	{
		if (del_mux_id_info->ipv4_addr == it_mapping->ipv4_addr)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Del this mapping with muxd %d\n",
			it_mapping->mux_id);
			mux_id_mapping.erase(it_mapping);
			break;
		}
	}

	if (it_mapping == mux_id_mapping.end())
	{
		IPACM_LOG(IPACM_LOG_ERR, "Can't find the matched rmnet_mux_id_info!\n");
	}

	return;
}

int IPACM_Config::query_mux_id(rmnet_mux_id_info *mux_id_info)
{
	list<rmnet_mux_id_info>::iterator it_mapping;

	/* print the info */
	if (!mux_id_info)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "mux_id_info is NULL\n");
		return IPACM_FAILURE;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "try to find 0x%X qmuxd\n", mux_id_info->ipv4_addr);

	/* check entry*/
	for(it_mapping = mux_id_mapping.begin(); it_mapping != mux_id_mapping.end(); it_mapping++)
	{
		if (mux_id_info->ipv4_addr == it_mapping->ipv4_addr)
		{
			mux_id_info->mux_id = it_mapping->mux_id;
			IPACM_LOG(IPACM_LOG_DEBUG, "Found the mapping with muxd %d\n",
			mux_id_info->mux_id);
			break;
		}
	}

	if (it_mapping == mux_id_mapping.end())
	{
		IPACM_LOG(IPACM_LOG_ERR, "Can't find the matched rmnet_mux_id_info!\n");
		return IPACM_FAILURE;
	}

	return IPACM_SUCCESS;
}

#endif //defined(FEATURE_SOCKSv5) && defined (IPA_SOCKV5_ADD)

#ifdef IPA_HW_FNR_STATS

void IPACM_Config::alloc_fnr_counter(void)
{
	if(ipacm_lan_stats_enable && (GetIPAVer(true) >= IPA_HW_v4_5)) {
		if (hw_fnr_stats_support == true) {
			IPACM_LOG(IPACM_LOG_ERR, "FnR counter allocated already, skip dup allocation\n");
		}
		if (ipacm_alloc_fnr_counters(&fnr_counters))
		{
			IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate fnr counters.\n");
		} else {
			IPACM_LOG(IPACM_LOG_INFO, "Allocating fnr counters :  Done\n");
			hw_fnr_stats_support = true;
		}
	}
}
#endif

#ifdef FEATURE_IPACM_PER_CLIENT_STATS
void IPACM_Config::stats_client_info(uint8_t *mac_addr, bool is_add)
{
	uint8_t mac_a[6] = {0};
	std::array<uint8_t, 6> mac = {0};

	if(pthread_mutex_lock(&stats_client_info_lock) != 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to lock the mutex\n");
		return ;
	}
	memcpy(mac_a,mac_addr,IPA_MAC_ADDR_SIZE);
	std::copy(std::begin(mac_a), std::end(mac_a), std::begin(mac));

	if(is_add) {
		mac_addrs_stats_cache.insert(mac);
	}
	else
	{
		if (mac_addrs_stats_cache.count(mac))
			mac_addrs_stats_cache.erase(mac);
	}
	pthread_mutex_unlock(&stats_client_info_lock);
	return;
}

bool IPACM_Config::client_in_stats_cache(uint8_t *mac_addr)
{
	bool is_enable = false;
	uint8_t mac_a[6] = {0};
	std::array<uint8_t, 6> mac = {0};

	if(pthread_mutex_lock(&stats_client_info_lock) != 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to lock the mutex\n");
		return is_enable;
	}
	memcpy(mac_a,mac_addr,IPA_MAC_ADDR_SIZE);
	std::copy(std::begin(mac_a), std::end(mac_a), std::begin(mac));

	/* In case of pipe disconnect and connect, we need to read this cache again.
	   Since qcmap add this mac info only once, we should not delete it here.
	   This info should be deleted only when explicitly called using
	   IPA_PER_CLIENT_STATS_DISCONNECT_EVENT */
	if (mac_addrs_stats_cache.count(mac))
	{
		is_enable = true;
	}
	else
	{
		is_enable = false;
	}
	pthread_mutex_unlock(&stats_client_info_lock);
	return is_enable;
}
#endif

bool IPACM_Config::insertOrAssignMacsecMap(struct ipa_macsec_map *macsecMap) {
	int netlinkIdx, ifaceTableIdx;
	ipacm_cmd_q_data eventItem;
	ipacm_event_data_all *eventData;

	if (!macsecMap)
		return false;

	IPACM_LOG(IPACM_LOG_ERR, "macsecMap->macsec_name=%s, macsecMap->phy_name=%s\n", macsecMap->macsec_name, macsecMap->phy_name);

	/* first check if we have macsec iface entry or not */
	if (IPACM_Iface::ipa_get_if_index(macsecMap->macsec_name, &netlinkIdx) == IPACM_SUCCESS &&
	    (ifaceTableIdx = IPACM_Iface::iface_ipa_index_query(netlinkIdx)) != INVALID_IFACE) {
		IPACM_LOG(IPACM_LOG_ERR, "iface_table[%d].iface_name=%s, physDevName=%s\n",
			ifaceTableIdx, iface_table[ifaceTableIdx].iface_name, iface_table[ifaceTableIdx].physDevName);
		IPACM_LOG(IPACM_LOG_DEBUG, "Will modify the existing macsec interface %s with new phy %s\n", macsecMap->macsec_name, macsecMap->phy_name);

		/* Modify an existing macsec interface macsec interface in the config table*/
		strlcpy(iface_table[ifaceTableIdx].physDevName, macsecMap->phy_name, sizeof(iface_table[ifaceTableIdx].physDevName));
		IPACM_LOG(IPACM_LOG_ERR, "iface_table[%d].iface_name=%s, physDevName=%s\n",
			ifaceTableIdx, iface_table[ifaceTableIdx].iface_name, iface_table[ifaceTableIdx].physDevName);
	} else {
		IPACM_LOG(IPACM_LOG_DEBUG, "Adding new macsec <-> physical mapping: %s <-> %s\n", macsecMap->macsec_name, macsecMap->phy_name);

		/* check if physical iface is valid */
		if (IPACM_Iface::ipa_get_if_index(macsecMap->phy_name, &netlinkIdx) == IPACM_FAILURE ||
		    (ifaceTableIdx = IPACM_Iface::iface_ipa_index_query(netlinkIdx)) == INVALID_IFACE) {
			/* can't find physical nic name, ignoring this macsec handling */
			IPACM_LOG(IPACM_LOG_ERR, "Got wrong physical NIC name: %s\n", macsecMap->phy_name);
			return false;
		}
		/* Replace a physical interface with macsec interface in the config table */
		iface_table[ifaceTableIdx].virtualIface = true;
		strlcpy(iface_table[ifaceTableIdx].iface_name, macsecMap->macsec_name, sizeof(iface_table[ifaceTableIdx].iface_name));
		strlcpy(iface_table[ifaceTableIdx].physDevName, macsecMap->phy_name, sizeof(iface_table[ifaceTableIdx].physDevName));
		IPACM_LOG(IPACM_LOG_ERR, "iface_table[%d].iface_name=%s, physDevName=%s\n",
			ifaceTableIdx, iface_table[ifaceTableIdx].iface_name, iface_table[ifaceTableIdx].physDevName);
		eventItem.event = IPA_CLEAN_NEIGHBOR_CACHE;
		eventData = static_cast<decltype(eventData)>(malloc(sizeof(*eventData)));
		if (!eventData) {
			IPACM_LOG(IPACM_LOG_ERR, "malloc failed\n");
			return IPACM_FAILURE;
		}
		memset(eventData, 0, sizeof(*eventData));
		strlcpy(eventData->iface_name, iface_table[ifaceTableIdx].physDevName, sizeof(eventData->iface_name));
		eventItem.evt_data = eventData;
		IPACM_LOG(IPACM_LOG_DEBUG, "Posting %s\n", getEventName(eventItem.event));
		IPACM_EvtDispatcher::PostEvt(&eventItem);
	}

	return true;
}

bool IPACM_Config::delMacsecMap(struct ipa_macsec_map *macsecMap) {
	int netlinkIdx, ifaceTableIdx;
	ipacm_cmd_q_data eventItem;
	ipacm_event_data_all *eventData;

	if (!macsecMap)
		return false;

	IPACM_LOG(IPACM_LOG_ERR, "macsecMap->macsec_name=%s, macsecMap->phy_name=%s\n", macsecMap->macsec_name, macsecMap->phy_name);

	if (IPACM_Iface::ipa_get_if_index(macsecMap->macsec_name, &netlinkIdx) != IPACM_SUCCESS) {
		if (IPACM_Iface::ipa_get_if_index(macsecMap->phy_name, &netlinkIdx) != IPACM_SUCCESS) {
			IPACM_LOG(IPACM_LOG_ERR, "macsec name and physical name not found in the Linux kernel\n");
			return false;
		}
	}
	ifaceTableIdx = IPACM_Iface::iface_ipa_index_query(netlinkIdx);
	if (ifaceTableIdx == INVALID_IFACE) {
		IPACM_LOG(IPACM_LOG_ERR, "netlinkIdx not known to ipacm\n");
		return false;
	}
	if (!iface_table[ifaceTableIdx].virtualIface) {
		IPACM_LOG(IPACM_LOG_ERR, "Interface marked as non-MACsec (non-virtual) iface_table[%d].virtualIface=%d\n", ifaceTableIdx,
			iface_table[ifaceTableIdx].virtualIface);
		return true;
	}

	/**
	 * Replace the requested macsec interface with physical
	 * interface
	 */
	IPACM_LOG(IPACM_LOG_ERR, "iface_table[%d].iface_name=%s, physDevName=%s\n", ifaceTableIdx, iface_table[ifaceTableIdx].iface_name,
		iface_table[ifaceTableIdx].physDevName);
	IPACM_LOG(IPACM_LOG_DEBUG, "Will replace the macsec interface: %s with %s\n", macsecMap->macsec_name, macsecMap->phy_name);
	iface_table[ifaceTableIdx].virtualIface = false;
	strlcpy(iface_table[ifaceTableIdx].iface_name, iface_table[ifaceTableIdx].physDevName,
		sizeof(iface_table[ifaceTableIdx].iface_name));
	IPACM_LOG(IPACM_LOG_ERR, "iface_table[%d].iface_name=%s, physDevName=%s\n", ifaceTableIdx, iface_table[ifaceTableIdx].iface_name,
		iface_table[ifaceTableIdx].physDevName);
	iface_table[ifaceTableIdx].physDevName[0] = '\0';

	eventItem.event = IPA_CLEAN_NEIGHBOR_CACHE;
	eventData = static_cast<decltype(eventData)>(malloc(sizeof(*eventData)));
	if (!eventData) {
		IPACM_LOG(IPACM_LOG_ERR, "malloc failed\n");
		return false;
	}
	memset(eventData, 0, sizeof(*eventData));
	strlcpy(eventData->iface_name, iface_table[ifaceTableIdx].iface_name, sizeof(eventData->iface_name));
	eventItem.evt_data = eventData;
	IPACM_LOG(IPACM_LOG_DEBUG, "Posting %s\n", getEventName(eventItem.event));
	IPACM_EvtDispatcher::PostEvt(&eventItem);

	return true;
}

void IPACM_Config::ip_pass_config_update(ipa_ioc_pdn_config *pdn_config, int if_index)
{
	int indx;
	int bridge_index;
	ipacm_bridge *bridge = NULL;

	if(pthread_mutex_lock(&ip_pass_mpdn_lock) != 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to lock the mutex\n");
		return;
	}

	if (pdn_config->enable)
	{
		indx = get_free_ip_pass_pdn_index(pdn_config->dev_name);
		if (indx < MAX_NUM_IP_PASS_MPDN)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Enable IP Passthrough: table index %d\n", indx);
			ip_pass_mpdn_table[indx].valid_entry = true;
			memcpy(ip_pass_mpdn_table[indx].ip_pass_mac,
					pdn_config->u.passthrough_cfg.client_mac_addr, IPA_MAC_ADDR_SIZE);
			ip_pass_mpdn_table[indx].ip_pass_dev_type =
				pdn_config->u.passthrough_cfg.device_type;
			ip_pass_mpdn_table[indx].ip_pass_skip_nat =
				pdn_config->u.passthrough_cfg.skip_nat;
			ip_pass_mpdn_table[indx].ip_pass_pdn_ip_addr =
				htonl(pdn_config->u.passthrough_cfg.pdn_ip_addr);
			ip_pass_mpdn_table[indx].vlan_id = pdn_config->u.passthrough_cfg.vlan_id;
			strlcpy(ip_pass_mpdn_table[indx].dev_name,
					pdn_config->dev_name, IPA_RESOURCE_NAME_MAX);
			ip_pass_mpdn_table[indx].is_default_pdn = pdn_config->default_pdn;
			ip_pass_mpdn_table[indx].if_index  = if_index;
			/* This is to avoid installing IPA private subnet Filter rules in case of
			 * IPPT without NAT scenario to avoid packets taking SW path because we
			 * are installing private subnet rules with public IP assigned to bridge
			 * since bridge has no longer the private IP assigned.*/

			if(pdn_config->u.passthrough_cfg.skip_nat)
			{
				bridge = IPACM_Iface::ipacmcfg->get_vlan_bridge_from_vid(pdn_config->u.passthrough_cfg.vlan_id);
				if (!bridge)
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "bridge is NULL with vid (%d), ignoring!\n",
							pdn_config->u.passthrough_cfg.vlan_id);
				}
				else
				{
					if (IPACM_Iface::ipa_get_if_index(bridge->bridge_name, &bridge_index) == IPACM_SUCCESS)
					{
						if(IPACM_Iface::ipacmcfg->DelPrivateSubnetByIfIndex(bridge_index) == true)
						{
							IPACM_LOG(IPACM_LOG_DEBUG, "Deleted IPACM bridge private subnet_addr for %s\n", bridge->bridge_name);
						}
						else
						{
							IPACM_LOG(IPACM_LOG_ERR, "Can't Delete IPACM private subnet_addr for %s\n", bridge->bridge_name);
						}
					}
					else
					{
						IPACM_LOG(IPACM_LOG_ERR, "get interface index failed for %s\n", bridge->bridge_name);
					}
				}
			}
		}
		else
			IPACM_LOG(IPACM_LOG_ERR, "IP Passthrough supports only 15 PDNs\n");
	}
	else
	{
		indx = get_ip_pass_pdn_index(pdn_config);
		if (indx < MAX_NUM_IP_PASS_MPDN)
		{
			/* Reset the configuration */
			IPACM_LOG(IPACM_LOG_DEBUG, "Reset IP Passthrough config: table index: %d devic_type: %d and PDN IP: 0x%x!\n",
					indx, pdn_config->pdn_cfg_type, htonl(pdn_config->u.passthrough_cfg.pdn_ip_addr));
			ip_pass_mpdn_table[indx].valid_entry = false;
			ip_pass_mpdn_table[indx].ip_pass_skip_nat = false;
			ip_pass_mpdn_table[indx].ip_pass_dev_type =
				IPACM_CLIENT_DEVICE_MAX;
			memset(ip_pass_mpdn_table[indx].ip_pass_mac, 0, IPA_MAC_ADDR_SIZE);
			ip_pass_mpdn_table[indx].vlan_id = 0;
			ip_pass_mpdn_table[indx].ip_pass_pdn_ip_addr = false;
			memset(ip_pass_mpdn_table[indx].dev_name, 0, IPA_RESOURCE_NAME_MAX);
			ip_pass_mpdn_table[indx].is_default_pdn = false;
			ip_pass_mpdn_table[indx].if_index = 0;
		}
		else
			IPACM_LOG(IPACM_LOG_ERR, "IP Passthrough PDN not found\n");
	}
	pthread_mutex_unlock(&ip_pass_mpdn_lock);
}

/**
 * Retrieves the interface index associated with a given VLAN ID.
 * Iterates through the configured VLAN interface list to locate the entry
 * matching the provided VLAN identifier. Obtains the interface index
 * using ipa_get_if_index() and returns it to the caller.
 *
 * @param vlan_id  VLAN identifier to resolve.
 * @return int     Interface index on success; 0(default) if VLAN ID not found; -1 on lookup fail.
*/
int IPACM_Config::ipa_get_if_idx_by_vid (uint16_t vlan_id)
{
	int if_index = 0;

	for(auto it_vlan = m_vlan_iface.begin(); it_vlan != m_vlan_iface.end(); it_vlan++)
	{
		if(it_vlan->vlan_id == vlan_id)
		{
			if(IPACM_Iface::ipa_get_if_index(it_vlan->vlan_iface_name, &(if_index)))
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Error getting interface index\n");
				return -1;
			}
			break;
		}
	}
	IPACM_LOG(IPACM_LOG_DEBUG, "Found interface index as %d for vid %d\n", if_index, vlan_id);
	return if_index;
}

/**
 * Disable collision handling for the given device name.
 * Removes the device entry from the collision map and posts a
 * IPA_PRIVATE_SUBNET_CHANGE_EVENT for all matching interfaces.
 * Allocated event payload memory is owned and freed by the event dispatcher.
 *
 * @param dev_name  Device/interface name (must be non-null and non-empty).
*/
void IPACM_Config::disable_collision(const char* dev_name)
{
	ipacm_event_data_fid* data_fid = nullptr;
	ipacm_cmd_q_data evt_data{};

	if (dev_name == nullptr || dev_name[0] == '\0') {
		IPACM_LOG(IPACM_LOG_ERR, "Invalid dev_name parameter\n");
		return;
	}

	if (pthread_mutex_lock(&ip_collision_lock) != 0) {
		IPACM_LOG(IPACM_LOG_ERR, "Unable to lock collision mutex\n");
		return;
	}

	std::string key(dev_name);
	auto it = ip_collision_map.find(key);
	if (it == ip_collision_map.end()) {
		IPACM_LOG(IPACM_LOG_ERR, "dev_name not found in ip_collision_map: %s\n", key.c_str());
		pthread_mutex_unlock(&ip_collision_lock);
		return;
	}

	int idx = it->second;
	IPACM_LOG(IPACM_LOG_DEBUG, "idx from ip_collision_map[dev_name] = %d\n", idx);
	IPACM_LOG(IPACM_LOG_DEBUG, "ipa_num_private_subnet count = %d\n", ipa_num_private_subnet);

	ip_collision_map.erase(it);
	pthread_mutex_unlock(&ip_collision_lock);

	for (int i = 0; i < ipa_num_private_subnet; i++) {
		IPACM_LOG(IPACM_LOG_DEBUG, "if_idx from private_subnet_table[i].if_index = %d\n", private_subnet_table[i].if_index);
		if(private_subnet_table[i].if_index == idx)
		{
			data_fid = (ipacm_event_data_fid *)malloc(sizeof(ipacm_event_data_fid));
			if(data_fid == NULL) {
				IPACM_LOG(IPACM_LOG_ERR, "Failed malloc for data_fid\n");
				return;
			}
			memset(data_fid, 0, (sizeof(ipacm_event_data_fid)));
			data_fid->if_index = idx;

			evt_data.event = IPA_PRIVATE_SUBNET_CHANGE_EVENT;
			evt_data.evt_data = data_fid;

			IPACM_LOG(IPACM_LOG_DEBUG, "Posting IPA_PRIVATE_SUBNET_CHANGE_EVENT with if_index: %d\n", idx);
			IPACM_LOG(IPACM_LOG_DEBUG, "Posting event:%d\n", evt_data.event);

			if (IPACM_EvtDispatcher::PostEvt(&evt_data) != IPACM_SUCCESS)
			{
				IPACM_LOG(IPACM_LOG_ERR, "PostEvt failed, cleaning up allocated memory\n");
				free(data_fid);
				data_fid = NULL;
			}
		}
	}
	return;
}

/**
 * Detects and handles IP collisions between the given WAN IP/mask and configured private subnets.
 * On the first detected collision, marks the subnet, resolves the interface index, posts an
 * IPA_PRIVATE_SUBNET_CHANGE_EVENT (the event dispatcher assumes ownership of the payload),
 * and updates the device→if_index mapping in ip_collision_map under mutex protection.
 *
 * @param dev_name  Device/interface name (must be non-null and non-empty).
 * @param wan_ip    WAN IPv4 address in host byte order.
 * @param wan_mask  WAN IPv4 subnet mask in host byte order.
 * @return true if a collision was detected and handled; false otherwise.
 */
bool IPACM_Config::detect_and_handle_collision(const char* dev_name, uint32_t wan_ip, uint32_t wan_mask)
{
	uint16_t vid = 0;
	int if_index = 0;
	ipacm_event_data_fid *data_fid = NULL;
	bool res = false;

	if (dev_name == nullptr || dev_name[0] == '\0') {
		IPACM_LOG(IPACM_LOG_ERR, "Invalid dev_name parameter\n");
		return false;
	}

	if(wan_ip == 0 || wan_mask == 0){
		IPACM_LOG(IPACM_LOG_DEBUG, "Collision detection not initiated for invalid wan_ip, either wan_ip or wan_mask is 0\n");
		return false;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "IP Collision processing started for dev_name: %s, ipa_num_private_subnet count = %d\n", dev_name, ipa_num_private_subnet);

	for (int i = 0; i < ipa_num_private_subnet; i++) {
		const auto& entry = private_subnet_table[i];

		IPACM_LOG(IPACM_LOG_DEBUG, "Checking subnet: 0x%x (%d.%d.%d.%d), mask: 0x%x against wan_ip: 0x%x (%d.%d.%d.%d), wan_mask: 0x%x\n", entry.subnet_addr,
			 (entry.subnet_addr >> 24) & 0xFF, (entry.subnet_addr >> 16) & 0xFF, (entry.subnet_addr >> 8) & 0xFF, entry.subnet_addr & 0xFF, entry.subnet_mask,
			 wan_ip, (wan_ip >> 24) & 0xFF, (wan_ip >> 16) & 0xFF, (wan_ip >> 8) & 0xFF, wan_ip & 0xFF, wan_mask);

		if (!is_ips_in_collision(entry.subnet_addr, entry.subnet_mask, wan_ip, wan_mask)) {
			continue;
		}

		if (private_subnet_table[i].isCollisionSubnet == true){
			res = true;
			continue;
		}

		IPACM_LOG(IPACM_LOG_DEBUG, "Collision detected for subnet: 0x%x, mask: 0x%x (wan_ip: 0x%x)\n", entry.subnet_addr, entry.subnet_mask, wan_ip);
		vid = get_bridge_vlan_mapping_from_subnet(entry.subnet_addr);
		if_index = ipa_get_if_idx_by_vid(vid);

		if (pthread_mutex_lock(&ip_collision_lock) != 0) {
			IPACM_LOG(IPACM_LOG_ERR, "Unable to lock collision mutex to update ip_collision_map\n");
			return res;
		}

		private_subnet_table[i].isCollisionSubnet = true;
		ip_collision_map[std::string(dev_name)] = if_index;

		if (pthread_mutex_unlock(&ip_collision_lock) != 0) {
			IPACM_LOG(IPACM_LOG_ERR, "Unable to unlock collision mutex after updating ip_collision_map\n");
		}

		ipacm_cmd_q_data evt_data{};
		data_fid = (ipacm_event_data_fid *)malloc(sizeof(ipacm_event_data_fid));
		if(data_fid == NULL) {
			IPACM_LOG(IPACM_LOG_ERR, "Failed malloc for data_fid\n");
			return false;
		}
		memset(data_fid, 0, (sizeof(ipacm_event_data_fid)));
		if (if_index != -1) {
			data_fid->if_index = if_index;
		}
		else {
			IPACM_LOG(IPACM_LOG_ERR, "Failed to resolve if_index for vid: %u (subnet: 0x%x)\n", vid, entry.subnet_addr);
			/* If if_index resolution failed, still queue the event with default if_index 0 */
		}

		evt_data.event    = IPA_PRIVATE_SUBNET_CHANGE_EVENT;
		evt_data.evt_data = data_fid;

		IPACM_LOG(IPACM_LOG_DEBUG, "Posting IPA_PRIVATE_SUBNET_CHANGE_EVENT with if_index: %d\n", if_index);
		IPACM_LOG(IPACM_LOG_DEBUG, "Posting event: %d\n", evt_data.event);

		if (IPACM_EvtDispatcher::PostEvt(&evt_data) != IPACM_SUCCESS) {
			IPACM_LOG(IPACM_LOG_ERR, "PostEvt failed (if_index: %d). Cleaning up payload.\n", if_index);
			free(data_fid);
			evt_data.evt_data = nullptr;
			return false;
		}

		return true;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "No collision detected for WAN IP: 0x%x\n", wan_ip);
	return res;
}

void IPACM_Config::add_qos_params_info(ipa_ioc_qos_config *data)
{
	list<qos_param_info>::iterator it_qos_params;
	qos_param_info new_qos_info = { 0 };
	ipacm_cmd_q_data evt_data;

	if (data->dir == 1)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "UL qos add params requested, no actions from ipa, dir : %d \n",data->dir);
		return;
	}

	if(pthread_mutex_lock(&qos_param_list_lock) != 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to lock the mutex\n");
		return;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "add_qos_params_info called start 0x%x,       end 0x%x \n",
			   m_qos_params.begin(), m_qos_params.end());
	IPACM_LOG(IPACM_LOG_DEBUG, "qos iface: %s vlan id: %d\n", data->dev_name, data->dir);
	for (it_qos_params = m_qos_params.begin(); it_qos_params != m_qos_params.end(); it_qos_params++)
	{
		if(strncmp(data->dev_name, it_qos_params->iface_name, sizeof(data->dev_name)) == 0 &&
		   (data->dir == it_qos_params->dir) &&
		   (data->ip_type == it_qos_params->ip_type) &&
		   (data->traffic_class == it_qos_params->traffic_class) &&
		   (data->src_ip_addr == it_qos_params->ip_tup.src_ip_addr) &&
		   (data->dst_ip_addr == it_qos_params->ip_tup.dst_ip_addr) &&
		   (data->src_port_start == it_qos_params->ip_tup.sport_start) &&
		   (data->src_port_end == it_qos_params->ip_tup.sport_end) &&
		   (data->dst_port_start == it_qos_params->ip_tup.dport_start) &&
		   (data->dst_port_end == it_qos_params->ip_tup.dport_end) &&
		   (data->protocol == it_qos_params->ip_tup.protocol) &&
		   (data->dscp == it_qos_params->dscp) &&
		   (data->pcp == it_qos_params->pcp) &&
		   (data->dscp_mark_val == it_qos_params->dscp_mark_val) &&
		   !memcmp(it_qos_params->dst_mac_addr, data->dst_mac_addr, sizeof(new_qos_info.dst_mac_addr)) &&
		   !memcmp(it_qos_params->ip_tup.src_v6_ip_addr, data->src_v6_ip_addr, sizeof(data->src_v6_ip_addr)) &&
		   !memcmp(it_qos_params->ip_tup.dst_v6_ip_addr, data->dst_v6_ip_addr, sizeof(data->dst_v6_ip_addr))
		   )
		{
			if (data->vlan_count)
			{
				for (uint16_t i = 0; i < data->vlan_count;i++)
				{
					if (data->vlan_ids[i] == it_qos_params->vlan_id)
					{
						IPACM_LOG(IPACM_LOG_DEBUG, "The qos param was added before with vlan id %d for tc %d\n", it_qos_params->vlan_id, it_qos_params->traffic_class);
						pthread_mutex_unlock(&qos_param_list_lock);
						return;
					}
				}
				IPACM_LOG(IPACM_LOG_ERR, "No matching vlan id %d for tc %d was found. Add a new entry\n", it_qos_params->vlan_id, it_qos_params->traffic_class);
			}
			else
			{
				IPACM_LOG(IPACM_LOG_ERR, "The qos param was added before with tc %d\n", it_qos_params->traffic_class);
				pthread_mutex_unlock(&qos_param_list_lock);
				return;
			}
		}
	}

	strlcpy(new_qos_info.iface_name, data->dev_name, sizeof(new_qos_info.iface_name));

	new_qos_info.cat = data->iface_cat;
	new_qos_info.dir = data->dir;
	new_qos_info.ip_type = data->ip_type;
	new_qos_info.traffic_class = data->traffic_class;

	new_qos_info.ip_tup.src_ip_addr = data->src_ip_addr;
	new_qos_info.ip_tup.src_sub_mask = data->src_subnet;
	new_qos_info.ip_tup.dst_ip_addr = data->dst_ip_addr;
	new_qos_info.ip_tup.dst_sub_mask = data->dst_subnet;

	new_qos_info.ip_tup.src_v6_ip_addr[0] = data->src_v6_ip_addr[0];
	new_qos_info.ip_tup.src_v6_ip_addr[1] = data->src_v6_ip_addr[1];
	new_qos_info.ip_tup.src_v6_ip_addr[2] = data->src_v6_ip_addr[2];
	new_qos_info.ip_tup.src_v6_ip_addr[3] = data->src_v6_ip_addr[3];
	new_qos_info.ip_tup.src_v6_sub_mask[0] = data->src_v6_ip_subnet[0];
	new_qos_info.ip_tup.src_v6_sub_mask[1] = data->src_v6_ip_subnet[1];
	new_qos_info.ip_tup.src_v6_sub_mask[2] = data->src_v6_ip_subnet[2];
	new_qos_info.ip_tup.src_v6_sub_mask[3] = data->src_v6_ip_subnet[3];

	new_qos_info.ip_tup.dst_v6_ip_addr[0] = data->dst_v6_ip_addr[0];
	new_qos_info.ip_tup.dst_v6_ip_addr[1] = data->dst_v6_ip_addr[1];
	new_qos_info.ip_tup.dst_v6_ip_addr[2] = data->dst_v6_ip_addr[2];
	new_qos_info.ip_tup.dst_v6_ip_addr[3] = data->dst_v6_ip_addr[3];
	new_qos_info.ip_tup.dst_v6_sub_mask[0] = data->dst_v6_ip_subnet[0];
	new_qos_info.ip_tup.dst_v6_sub_mask[1] = data->dst_v6_ip_subnet[1];
	new_qos_info.ip_tup.dst_v6_sub_mask[2] = data->dst_v6_ip_subnet[2];
	new_qos_info.ip_tup.dst_v6_sub_mask[3] = data->dst_v6_ip_subnet[3];

	new_qos_info.ip_tup.sport_start = data->src_port_start;
	new_qos_info.ip_tup.sport_end = data->src_port_end;
	new_qos_info.ip_tup.dport_start = data->dst_port_start;
	new_qos_info.ip_tup.dport_end = data->dst_port_end;

	new_qos_info.ip_tup.protocol = data->protocol;

	new_qos_info.ip_tup.vlan_count = data->vlan_count;

	if (data->vlan_count)
	{
		for (int i = 0; i < new_qos_info.ip_tup.vlan_count; i++)
		{
			new_qos_info.vlan_id = data->vlan_ids[0];
		}
	}

	memcpy(new_qos_info.src_mac_addr, data->src_mac_addr, sizeof(new_qos_info.src_mac_addr));
	memcpy(new_qos_info.dst_mac_addr, data->dst_mac_addr, sizeof(new_qos_info.dst_mac_addr));

	new_qos_info.dscp = data->dscp;
	new_qos_info.pcp = data->pcp;
	new_qos_info.dscp_mark_val = data->dscp_mark_val;

	m_qos_params.push_front(new_qos_info);

	/*
	 * sort() must be called BEFORE unlock(), inside the
	 * section, so the list is fully sorted before any other thread
	 * can observe it.
	*/
	m_qos_params.sort(
		[](const qos_param_info &a, const qos_param_info &b) {
			return a.traffic_class > b.traffic_class;
	});
	pthread_mutex_unlock(&qos_param_list_lock);

	IPACM_LOG(IPACM_LOG_DEBUG, "Added qos iface: %s vlan id: %d with traffic class :%d \n", data->dev_name, data->dir, data->traffic_class);
	IPACM_LOG(IPACM_LOG_DEBUG, "qos params list size now :%d \n", m_qos_params.size());


	//Send qos rule add event
	evt_data.event = IPA_QOS_RULE_ADD_EVENT;
	qos_param_info *qos_param = NULL;
	qos_param = (qos_param_info *)malloc(sizeof(qos_param_info));
	if (qos_param == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to allocate memory\n");
		return;
	}
	memset(qos_param, 0, sizeof(qos_param_info));
	memcpy(qos_param, &new_qos_info, sizeof(qos_param_info));
	evt_data.evt_data = (void *)qos_param;

	IPACM_LOG(IPACM_LOG_DEBUG, "Posting event %s\n",
			   IPACM_Iface::ipacmcfg->getEventName(evt_data.event));
	IPACM_EvtDispatcher::PostEvt(&evt_data);
	IPACM_LOG(IPACM_LOG_DEBUG, "Posted IPA_QOS_RULE_ADD_EVENT.\n");
	return;
}


void IPACM_Config::delete_qos_params_info(ipa_ioc_qos_config *data)
{
	list<qos_param_info>::iterator it_qos_params;
	qos_param_info new_qos_info;
	qos_client_info new_client_info;
	ipacm_cmd_q_data evt_data;
	list<qos_client_info>::iterator it_qos_client;
	int i = 0;

	if (data->dir == 1)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "UL qos delete params requested, no actions from ipa, dir : %d \n",data->dir);
		return;
	}

	if(pthread_mutex_lock(&qos_param_list_lock) != 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to lock the mutex\n");
		return;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "qos iface: %s vlan id: %d\n", data->dev_name, data->dir);
	for(it_qos_params = m_qos_params.begin(); it_qos_params != m_qos_params.end(); it_qos_params++)
	{
		if(strncmp(data->dev_name, it_qos_params->iface_name, sizeof(data->dev_name)) == 0 &&
		   (data->dir == it_qos_params->dir) &&
		   (data->ip_type == it_qos_params->ip_type) &&
		   (data->traffic_class == it_qos_params->traffic_class) &&
		   (data->src_ip_addr == it_qos_params->ip_tup.src_ip_addr) &&
		   (data->dst_ip_addr == it_qos_params->ip_tup.dst_ip_addr) &&
		   (data->src_port_start == it_qos_params->ip_tup.sport_start) &&
		   (data->src_port_end == it_qos_params->ip_tup.sport_end) &&
		   (data->dst_port_start == it_qos_params->ip_tup.dport_start) &&
		   (data->dst_port_end == it_qos_params->ip_tup.dport_end) &&
		   (data->protocol == it_qos_params->ip_tup.protocol) &&
		   (data->dscp == it_qos_params->dscp) &&
		   (data->pcp == it_qos_params->pcp) &&
		   (data->dscp_mark_val == it_qos_params->dscp_mark_val) &&
		   !memcmp(it_qos_params->dst_mac_addr, data->dst_mac_addr, sizeof(new_qos_info.dst_mac_addr)) &&
		   !memcmp(it_qos_params->ip_tup.src_v6_ip_addr, data->src_v6_ip_addr, sizeof(data->src_v6_ip_addr)) &&
		   !memcmp(it_qos_params->ip_tup.dst_v6_ip_addr, data->dst_v6_ip_addr, sizeof(data->dst_v6_ip_addr))
		   )
		{
			//Send qos rule del event
			evt_data.event = IPA_QOS_RULE_DEL_EVENT;
			qos_delete_param_info *qos_param = NULL;
			qos_param = (qos_delete_param_info *)malloc(sizeof(qos_delete_param_info) + it_qos_params->qos_client_list.size() * sizeof(qos_client_info));
			if (qos_param == NULL)
			{
				pthread_mutex_unlock(&qos_param_list_lock);
				IPACM_LOG(IPACM_LOG_ERR, "Unable to allocate memory\n");
				return;
			}

			qos_param->client_cnt = it_qos_params->qos_client_list.size();
			for (it_qos_client = it_qos_params->qos_client_list.begin(); it_qos_client != it_qos_params->qos_client_list.end(); ++it_qos_client)
			{
				qos_param->qos_client_list[i].qos_rt_rule_hdl_v4 = it_qos_client->qos_rt_rule_hdl_v4;
				qos_param->qos_client_list[i].qos_rt_rule_hdl_v6 = it_qos_client->qos_rt_rule_hdl_v6;
				IPACM_LOG(IPACM_LOG_DEBUG, "v6 rule to delete wan hdl %d\n",
						qos_param->qos_client_list[i].qos_rt_rule_hdl_v6);
				qos_param->qos_client_list[i].route_rule_set_v4 = it_qos_client->route_rule_set_v4;
				qos_param->qos_client_list[i].route_rule_set_v6 = it_qos_client->route_rule_set_v6;

				qos_param->qos_client_list[i].dscp_hpc_hdl_v4 = it_qos_client->dscp_hpc_hdl_v4;
				qos_param->qos_client_list[i].dscp_hpc_hdl_v6 = it_qos_client->dscp_hpc_hdl_v6;
				i++;
			}

			evt_data.evt_data = (void *)qos_param;

			IPACM_LOG(IPACM_LOG_DEBUG, "Posting event %s\n",
			   IPACM_Iface::ipacmcfg->getEventName(evt_data.event));
			IPACM_EvtDispatcher::PostEvt(&evt_data);
			IPACM_LOG(IPACM_LOG_DEBUG, "Posted IPA_QOS_RULE_DEL_EVENT.\n");


			m_qos_params.erase(it_qos_params);
			break;
		}
	}

	pthread_mutex_unlock(&qos_param_list_lock);

	IPACM_LOG(IPACM_LOG_DEBUG, "Deleted qos iface: %s vlan id: %d with traffic class :%d \n", data->dev_name, data->dir, data->traffic_class);
	IPACM_LOG(IPACM_LOG_DEBUG, "qos params list size now :%d \n", m_qos_params.size());
	return;
}

void IPACM_Config::flush_qos_params_info(ipa_ioc_qos_config *data)
{
	list<qos_param_info>::iterator it_qos_params;
	qos_param_info new_qos_info;
	ipacm_cmd_q_data evt_data;
	list<qos_client_info>::iterator it_qos_client;
	int i = 0;
	qos_delete_param_info *qos_param = NULL;

	if(pthread_mutex_lock(&qos_param_list_lock) != 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to lock the mutex\n");
		return;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "qos iface: %s vlan id: %d\n", data->dev_name, data->dir);
	for (it_qos_params = m_qos_params.begin(); it_qos_params != m_qos_params.end(); )
	{
		i = 0; // reset the value for each qos param
		IPACM_LOG(IPACM_LOG_DEBUG, "Flusing the qos parameters \n");
		//Send qos rule del event
		evt_data.event = IPA_QOS_RULE_DEL_EVENT;

		qos_param = (qos_delete_param_info *)malloc(sizeof(qos_delete_param_info) + it_qos_params->qos_client_list.size() * sizeof(qos_client_info));
		if (qos_param == NULL)
		{
			pthread_mutex_unlock(&qos_param_list_lock);
			IPACM_LOG(IPACM_LOG_ERR, "Unable to allocate memory\n");
			return;
		}

		memset(qos_param, 0, sizeof(qos_delete_param_info) + it_qos_params->qos_client_list.size() * sizeof(qos_client_info));
		qos_param->client_cnt = it_qos_params->qos_client_list.size();
		for (it_qos_client = it_qos_params->qos_client_list.begin(); it_qos_client != it_qos_params->qos_client_list.end(); ++it_qos_client)
		{
			qos_param->qos_client_list[i].qos_rt_rule_hdl_v4 = it_qos_client->qos_rt_rule_hdl_v4;
			qos_param->qos_client_list[i].qos_rt_rule_hdl_v6 = it_qos_client->qos_rt_rule_hdl_v6;
			qos_param->qos_client_list[i].route_rule_set_v4 = it_qos_client->route_rule_set_v4;
			qos_param->qos_client_list[i].route_rule_set_v6 = it_qos_client->route_rule_set_v6;

			IPACM_LOG(IPACM_LOG_DEBUG, "Index i: %d stored v4 hdl %d v6 hdl %d v4_set %d, v6_set %d\n", i,
			it_qos_client->qos_rt_rule_hdl_v4,
			it_qos_client->qos_rt_rule_hdl_v6,
			it_qos_client->route_rule_set_v4,
			it_qos_client->route_rule_set_v6);
			qos_param->qos_client_list[i].dscp_hpc_hdl_v4 = it_qos_client->dscp_hpc_hdl_v4;
			qos_param->qos_client_list[i].dscp_hpc_hdl_v6 = it_qos_client->dscp_hpc_hdl_v6;

			i++;
		}

		evt_data.evt_data = (void *)qos_param;

		IPACM_LOG(IPACM_LOG_DEBUG, "Posting event %s\n",
				   IPACM_Iface::ipacmcfg->getEventName(evt_data.event));
		IPACM_EvtDispatcher::PostEvt(&evt_data);
		IPACM_LOG(IPACM_LOG_DEBUG, "Posted IPA_QOS_RULE_DEL_EVENT.\n");

		it_qos_params = m_qos_params.erase(it_qos_params);
	}

	pthread_mutex_unlock(&qos_param_list_lock);

	IPACM_LOG(IPACM_LOG_DEBUG, "Flushed qos params list size now :%d \n", m_qos_params.size());
	return;
}

bool IPACM_Config::is_unique_local_ipv6_addr(uint32_t* ipv6_addr)
{
	uint32_t ipv6_unique_local_prefix, ipv6_unique_local_prefix_mask;

	if(ipv6_addr == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "IPv6 address is empty.\n");
		return false;
	}
	IPACM_LOG(IPACM_LOG_DEBUG, "Get ipv6 address with first word 0x%08x.\n", ipv6_addr[0]);

	ipv6_unique_local_prefix = 0xFD000000;
	ipv6_unique_local_prefix_mask = 0xFF000000;
	if((ipv6_addr[0] & ipv6_unique_local_prefix_mask) == (ipv6_unique_local_prefix & ipv6_unique_local_prefix_mask))
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "This IPv6 address is unique local IPv6 address.\n");
		return true;
	}
	return false;
}

