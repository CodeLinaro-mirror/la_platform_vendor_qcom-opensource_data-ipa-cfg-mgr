/*
 * Copyright (c) 2013-2021 The Linux Foundation. All rights reserved.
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
	IPACM_Lan.cpp

	@brief
	This file implements the LAN iface functionality.

	@Author
	Skylar Chang

*/
#include <string.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include "IPACM_Netlink.h"
#include "IPACM_Lan.h"
#include "IPACM_IfaceManager.h"
#include "linux/rmnet_ipa_fd_ioctl.h"
#include "linux/ipa_qmi_service_v01.h"
#include "linux/msm_ipa.h"
#include "IPACM_ConntrackListener.h"
#include <sys/ioctl.h>
#include <fcntl.h>
#include <memory>
#include <cstdio>
#include <iostream>
#include <vector>
#include <cctype>
#include "utilities/uapi_helper.h"


using std::string;
using std::vector;


bool IPACM_Lan::odu_up = false;

#ifdef FEATURE_IPACM_PER_CLIENT_STATS
bool IPACM_Lan::lan_stats_inited = false;
ipa_lan_client_idx IPACM_Lan::active_lan_client_index_odu[IPA_MAX_NUM_HW_PATH_CLIENTS];
ipa_lan_client_idx IPACM_Lan::inactive_lan_client_index_odu[IPA_MAX_NUM_HW_PATH_CLIENTS];
#endif


/* for default single pdn use-case: 1 prefix+1 mtu*/
#define IPv6_PREFIX_DEFAULT_PDN_RULE_NUM 2

IPACM_Lan::IPACM_Lan(char *iface_name, int iface_index) : IPACM_Iface(iface_name, iface_index)
{
	num_eth_client = 0;
	header_name_count = 0;
	ipv6_set = 0;
	ipv4_header_set = false;
	ipv6_header_set = false;
	odu_route_rule_v4_hdl = NULL;
	odu_route_rule_v6_hdl = NULL;
	eth_client = NULL;
	int i, m_fd_odu, ret = IPACM_SUCCESS;
	eth_client_len = 0;
	is_l2tp_iface = false;
#ifdef FEATURE_IPACM_PER_CLIENT_STATS
	int max_clients = (IPACM_Iface::ipacmcfg->ipacm_lan_stats_enable) ? IPA_MAX_NUM_HW_PATH_CLIENTS:
		IPA_MAX_NUM_ETH_CLIENTS;
	is_odu = false;
#else
	int max_clients = IPA_MAX_NUM_ETH_CLIENTS;
#endif
#ifdef FEATURE_VLAN_MPDN
	if(IPACM_Iface::ipacmcfg->ipacm_mpdn_enable)
		max_clients = IPA_MAX_NUM_VLAN_CLIENTS;
#endif
	memset(&xlat_ctx, 0, sizeof(xlat_context));

	Nat_App = NatApp::GetInstance();
	if (Nat_App == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "unable to get Nat App instance \n");
		return;
	}

	memset(num_wan_ul_fl_rule_v4, 0, sizeof(num_wan_ul_fl_rule_v4));
	memset(num_wan_ul_fl_rule_v6, 0, sizeof(num_wan_ul_fl_rule_v6));
	memset(num_wan_subnet_rules, 0, sizeof(num_wan_subnet_rules));
	memset(num_wan_prefix_rules, 0, sizeof(num_wan_prefix_rules));

	hdr_len = 0;
	memset(wan_ul_fl_rule_hdl_v4, 0, sizeof(wan_ul_fl_rule_hdl_v4));
	memset(wan_ul_fl_rule_hdl_v6, 0, sizeof(wan_ul_fl_rule_hdl_v6));

#ifdef FEATURE_IPACM_UL_FIREWALL
	IPACM_LOG(IPACM_LOG_DEBUG, "Mem-setting iface_ul_firewall of size %d\n", sizeof(iface_ul_firewall));
	memset(&iface_ul_firewall, 0, sizeof(iface_ul_firewall));
#endif

	is_active = true;
	memset(ipv4_icmp_flt_rule_hdl, 0, sizeof(ipv4_icmp_flt_rule_hdl));

	is_mode_switch = false;
	if_ipv4_subnet =0;
	memset(private_fl_rule_hdl, 0, sizeof(private_fl_rule_hdl));
	memset(ipv6_prefix_flt_rule_hdl, 0, sizeof(ipv6_prefix_flt_rule_hdl));
	memset(ipv6_icmp_flt_rule_hdl, 0, sizeof(ipv6_icmp_flt_rule_hdl));
	memset(modem_ul_v4_set, 0, sizeof(modem_ul_v4_set));
	memset(modem_ul_v6_set, 0, sizeof(modem_ul_v6_set));
	memset(ipv6_prefix, 0, sizeof(ipv6_prefix));

	vlan_hdr_hdl = 0;

#ifdef FEATURE_VLAN_MPDN
	is_vlan_offload_disabled = false;
	memset(v4_mux_up, 0, sizeof(v4_mux_up[0]) * IPA_MAX_NUM_HW_PDNS);
	memset(v6_mux_up, 0, sizeof(v6_mux_up[0]) * IPA_MAX_NUM_HW_PDNS);
	memset(vlan_sta_info, 0, sizeof(vlan_sta_info));
#endif

#ifdef FEATURE_L2TP
	l2tp_ul_dummy_hdr_hdl = 0;
	l2tp_ul_hdr_proc_ctx_hdl = 0;
	memset(l2tp_inner_private_subnet_flt_rule_hdl, 0 , sizeof(l2tp_inner_private_subnet_flt_rule_hdl));
#ifdef IPA_L2TP_TUNNEL_UDP
	l2tp_udp_dflt_flt_tule_offset = 0;
	memset(tcp_syn_flt_rule_hdl, 0, sizeof(tcp_syn_flt_rule_hdl));
	memset(l2tp_udp_dflt_flt_rule_hdl, 0, sizeof(l2tp_udp_dflt_flt_rule_hdl));
#endif
#endif

#ifdef FEATURE_SOCKSv5
	memset(socksv5_flt_hdl_v6, 0, sizeof(socksv5_flt_hdl_v6));
	num_socksv5_flt = 0;
	socksv5_set = false;
#endif

	/* support eth multiple clients */
	if(iface_query != NULL)
	{
		if(ipa_if_cate != WLAN_IF)
		{
			eth_client_len = (sizeof(ipa_eth_client)) + (iface_query->num_tx_props * sizeof(eth_client_rt_hdl));
			eth_client = (ipa_eth_client *)calloc(max_clients, eth_client_len);
			if (eth_client == NULL)
			{
				IPACM_LOG(IPACM_LOG_INFO, "ERROR: unable to allocate memory for eth_client\n");
				return;
			}
		}

		IPACM_LOG(IPACM_LOG_INFO, "IPACM->IPACM_Lan(%d) constructor: Tx:%d Rx:%d \n", ipa_if_num,
					 iface_query->num_tx_props, iface_query->num_rx_props);

		/* ODU routing table initilization */
		if(ipa_if_cate == ODU_IF)
		{
			odu_route_rule_v4_hdl = (uint32_t *)calloc(iface_query->num_tx_props, sizeof(uint32_t));
			odu_route_rule_v6_hdl = (uint32_t *)calloc(iface_query->num_tx_props, sizeof(uint32_t));
			if ((odu_route_rule_v4_hdl == NULL) || (odu_route_rule_v6_hdl == NULL))
			{
				IPACM_LOG(IPACM_LOG_INFO, "ERROR: unable to allocate memory\n");
				if(odu_route_rule_v4_hdl != NULL)
				{
					free(odu_route_rule_v4_hdl);
				}
				else if(odu_route_rule_v6_hdl != NULL)
				{
					free(odu_route_rule_v6_hdl);
				}
				return;
			}
		}
	}
#ifdef FEATURE_IPACM_PER_CLIENT_STATS
	if (rx_prop)
	{
		if (rx_prop->rx[0].src_pipe == IPA_CLIENT_ODU_PROD)
			is_odu = true;
		else
			is_odu = false;
	}

	/* Update the device type. */
	if (ipa_if_cate == LAN_IF)
	{
		device_type = IPACM_CLIENT_DEVICE_TYPE_USB;
	}
	else if (ipa_if_cate == ODU_IF && is_odu)
	{
		device_type = IPACM_CLIENT_DEVICE_TYPE_ODU;
	}
	else if (ipa_if_cate == ODU_IF || ipa_if_cate == ETH_IF)
	{
		device_type = IPACM_CLIENT_DEVICE_TYPE_ETH;
	}
	else
		IPACM_LOG(IPACM_LOG_ERR, "Invalid iface category %d\n", ipa_if_cate);


	IPACM_LOG(IPACM_LOG_DEBUG, "Device type %d\n", device_type);

	for (i = 0; i < IPA_MAX_NUM_HW_PATH_CLIENTS; i++)
	{
		active_lan_client_index[i].lan_stats_idx = -1;
		memset(active_lan_client_index[i].mac, 0, IPA_MAC_ADDR_SIZE);
		inactive_lan_client_index[i].lan_stats_idx = -1;
		memset(inactive_lan_client_index[i].mac, 0, IPA_MAC_ADDR_SIZE);
	}
	if (lan_stats_inited == false)
	{
		for (i = 0; i < IPA_MAX_NUM_HW_PATH_CLIENTS; i++)
		{
			active_lan_client_index_odu[i].lan_stats_idx = -1;
			memset(active_lan_client_index_odu[i].mac, 0, IPA_MAC_ADDR_SIZE);
			inactive_lan_client_index_odu[i].lan_stats_idx = -1;
			memset(inactive_lan_client_index_odu[i].mac, 0, IPA_MAC_ADDR_SIZE);
		}
		lan_stats_inited = true;
	}

#endif
	/* ODU routing table initilization */
	if(ipa_if_cate == ODU_IF)
	{
		/* only do one time ioctl to odu-driver to infrom in router or bridge mode*/
		if (IPACM_Lan::odu_up != true)
		{
				m_fd_odu = open(IPACM_Iface::ipacmcfg->DEVICE_NAME_ODU, O_RDWR);
				if (0 == m_fd_odu)
				{
					IPACM_LOG(IPACM_LOG_ERR, "ERROR: Failed opening %s.\n", IPACM_Iface::ipacmcfg->DEVICE_NAME_ODU);
					return ;
				}

				if(IPACM_Iface::ipacmcfg->ipacm_odu_router_mode == true)
				{
					ret = ioctl(m_fd_odu, ODU_BRIDGE_IOC_SET_MODE, ODU_BRIDGE_MODE_ROUTER);
					IPACM_Iface::ipacmcfg->ipacm_odu_enable = true;
				}
				else
				{
					ret = ioctl(m_fd_odu, ODU_BRIDGE_IOC_SET_MODE, ODU_BRIDGE_MODE_BRIDGE);
					IPACM_Iface::ipacmcfg->ipacm_odu_enable = true;
				}

				if (ret)
				{
					IPACM_LOG(IPACM_LOG_ERR, "Failed tell odu-driver the mode\n");
				}
				IPACM_LOG(IPACM_LOG_DEBUG,"Tell odu-driver in router-mode(%d)\n", IPACM_Iface::ipacmcfg->ipacm_odu_router_mode);
				IPACM_LOG(IPACM_LOG_DEBUG, "odu is up: odu-driver in router-mode(%d) \n", IPACM_Iface::ipacmcfg->ipacm_odu_router_mode);
				close(m_fd_odu);
				IPACM_Lan::odu_up = true;
		}
	}

	each_client_rt_rule_count[IPA_IP_v4] = 0;
	each_client_rt_rule_count[IPA_IP_v6] = 0;
	if(iface_query != NULL && tx_prop != NULL)
	{
		for(i=0; i<iface_query->num_tx_props; i++)
			each_client_rt_rule_count[tx_prop->tx[i].ip]++;
	}
	IPACM_LOG(IPACM_LOG_DEBUG, "Need to add %d IPv4 and %d IPv6 routing rules for eth bridge for each client.\n", each_client_rt_rule_count[IPA_IP_v4], each_client_rt_rule_count[IPA_IP_v6]);

#ifdef FEATURE_IPA_ANDROID
	/* set the IPA-client pipe enum */
	if(ipa_if_cate == LAN_IF)
	{
		handle_tethering_client(false, IPACM_CLIENT_USB);
	}
#endif

#ifdef FEATURE_L2TP
	if(ipa_if_cate == ODU_IF && iface_query && iface_query->num_rx_props
		&& iface_query->num_tx_props)
	{
		if (IPACM_Iface::ipacmcfg->ipacm_l2tp_enable == IPACM_L2TP_E2E)
		{
			install_l2tp_ul_hdr_proc_ctx();
		}
#ifdef IPA_L2TP_TUNNEL_UDP
		if (IPACM_Iface::ipacmcfg->ipacm_l2tp_enable != IPACM_L2TP_DISABLE)
		{
			if(tx_prop != NULL)
			{
				/* Give L2TP enable info to IPA-driver */
				m_fd_odu = open(IPA_DEVICE_NAME, O_RDWR);
				if (0 == m_fd_odu)
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "Failed opening %s.\n", IPA_DEVICE_NAME);
				}

				ret = ioctl(m_fd_odu, IPA_IOC_UPDATE_L2TP_CONFIG, tx_prop->tx[0].dst_pipe);
				if (ret)
				{
					IPACM_LOG(IPACM_LOG_ERR, "Failed to update L2TP config\n");
				}
				close(m_fd_odu);
			}
		}
#endif
	}
#endif

	return;
}

IPACM_Lan::~IPACM_Lan()
{
	/* free the client details*/
	if(eth_client != NULL)
	{
		free(eth_client);
	}
	if(odu_route_rule_v4_hdl != NULL)
	{
		free(odu_route_rule_v4_hdl);
	}
	if(odu_route_rule_v6_hdl != NULL)
	{
		free(odu_route_rule_v6_hdl);
	}
	IPACM_EvtDispatcher::deregistr(this);
	IPACM_IfaceManager::deregistr(this);
	return;
}

/* LAN-iface's callback function */
void IPACM_Lan::event_callback(ipa_cm_event_id event, void *param)
{
	if(is_active == false && event != IPA_LAN_DELETE_SELF)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "The interface is no longer active, return.\n");
		return;
	}

	int ipa_interface_index;
	ipacm_ext_prop* ext_prop;
	ipacm_event_iface_up* data_wan;
	ipacm_event_iface_up_tehter* data_wan_tether;
	list <ipacm_event_data_all>::iterator it;
	ipacm_event_data_all *data_all=NULL;
	ipacm_event_data_vlan *vlan_data = NULL;
	vlan_iface_info *del_vlan_info = NULL;
	ipacm_cmd_q_data evt_data;
	int clnt_indx = 0;
	ipa_bridge_vlan_mapping_info mapping_info;
	ipa_macsec_map *macsecMap;

	switch (event)
	{
	case IPA_LINK_DOWN_EVENT:
		{
			ipacm_event_data_fid *data = (ipacm_event_data_fid *)param;
			ipa_interface_index = iface_ipa_index_query(data->if_index);
			if (ipa_interface_index == ipa_if_num)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_LINK_DOWN_EVENT\n");
				handle_down_evt();
				IPACM_Iface::ipacmcfg->DelNatIfaces(dev_name); // delete NAT-iface
				return;
			}
#ifdef FEATURE_L2TP
			/* When an L2TP vlan interface (e.g. eth0.100) goes down,
			 * IPACM_Neighbor clears that MAC from the neigh cache immediately.
			 * The subsequent IPA_DEL_NEIGH_EVENT from the kernel then cannot
			 * find the MAC and skips the IPA_NEIGH_CLIENT_IP_ADDR_DEL_EVENT
			 * posting, leaving L2TP rules installed.
			 *
			 * Handle it here on the ODU parent by iterating eth_clients matched
			 * by if_index and invoking the same cleanup as
			 * IPA_NEIGH_CLIENT_IP_ADDR_DEL_EVENT would have done.
			 *
			 * Double-free is prevented because:
			 * - uninstall_l2tp_rules() removes the eth_client entry from the
			 *   array, so a second call (e.g. from a late NEIGH_IP_ADDR_DEL_EVENT)
			 *   returns early (IPACM_INVALID_INDEX).
			 * - eth_bridge_post_event(IPA_ETH_BRIDGE_CLIENT_DEL) is idempotent
			 *   in IPACM_LanToLan. */
			else if ((IPACM_Iface::ipacmcfg->ipacm_l2tp_enable == IPACM_L2TP ||
				IPACM_Iface::ipacmcfg->ipacm_l2tp_enable == IPACM_L2TP_E2E) &&
				ipa_if_cate == ODU_IF &&
				IPACM_Iface::ipacmcfg->check_l2tp_iface(data->iface_name))
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "L2TP vlan iface %s link down on ODU iface %s, cleaning rules\n",
					data->iface_name, dev_name);
				/* Iterate in reverse: uninstall_l2tp_rules() may compact the
				 * eth_client array (num_eth_client--), so reverse order avoids
				 * skipping the element that shifts into the deleted slot. */
				for (int cnt = num_eth_client - 1; cnt >= 0; cnt--)
				{
					if (get_client_memptr(eth_client, cnt)->if_index == data->if_index &&
						get_client_memptr(eth_client, cnt)->if_index_set)
					{
						IPACM_LOG(IPACM_LOG_DEBUG, "L2TP link down: clean rules for "
							"eth_client[%d] MAC %02x:%02x:%02x:%02x:%02x:%02x\n", cnt,
							get_client_memptr(eth_client, cnt)->mac[0],
							get_client_memptr(eth_client, cnt)->mac[1],
							get_client_memptr(eth_client, cnt)->mac[2],
							get_client_memptr(eth_client, cnt)->mac[3],
							get_client_memptr(eth_client, cnt)->mac[4],
							get_client_memptr(eth_client, cnt)->mac[5]);
						if (IPACM_Iface::ipacmcfg->ipacm_l2tp_enable == IPACM_L2TP)
						{
							/* IPACM_L2TP: cross-interface LanToLan rules are owned
							 * by IPACM_LanToLan; uninstall via bridge event. */
							eth_bridge_post_event(IPA_ETH_BRIDGE_CLIENT_DEL, IPA_IP_v4,
								get_client_memptr(eth_client, cnt)->mac, NULL,
								data->iface_name);
						}
						else /* IPACM_L2TP_E2E */
						{
							/* IPACM_L2TP_E2E: per-client DL first/second pass
							 * headers and routing rules live on this ODU instance;
							 * uninstall them directly. */
							ipacm_event_data_all del_data;
							memset(&del_data, 0, sizeof(del_data));
							memcpy(del_data.mac_addr,
								get_client_memptr(eth_client, cnt)->mac,
								sizeof(del_data.mac_addr));
							del_data.if_index = (uint8_t)data->if_index;
							strlcpy(del_data.iface_name, data->iface_name,
								sizeof(del_data.iface_name));
#ifdef IPA_L2TP_TUNNEL_UDP
							del_data.iptype = IPA_IP_MAX;
#else
							del_data.iptype = IPA_IP_v4;
#endif
							uninstall_l2tp_rules(&del_data);
						}
					}
				}
			}
#endif /* FEATURE_L2TP */
		}
		break;

	case IPA_CFG_CHANGE_EVENT:
		{
			if ( IPACM_Iface::ipacmcfg->iface_table[ipa_if_num].if_cat != ipa_if_cate)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_CFG_CHANGE_EVENT and category changed\n");
				/* delete previous instance */
				handle_down_evt();
				IPACM_Iface::ipacmcfg->DelNatIfaces(dev_name); // delete NAT-iface
				is_mode_switch = true; // need post internal usb-link up event
				return;
			}
			/* Add Natting iface to IPACM_Config if there is  Rx/Tx property */
			if (rx_prop != NULL || tx_prop != NULL)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, " Has rx/tx properties registered for iface %s, add for NATTING \n", dev_name);
				IPACM_Iface::ipacmcfg->AddNatIfaces(dev_name);
#ifdef FEATURE_VLAN_MPDN
				if (IPACM_Iface::ipacmcfg->ipacm_mpdn_enable == TRUE)
				{
					IPACM_Iface::ipacmcfg->restore_vlan_nat_ifaces(dev_name);
				}
#endif
			}
		}
		break;
#ifdef FEATURE_IPv6CT_DISABLED
#ifdef FEATURE_IPACM_UL_FIREWALL
	case IPA_FIREWALL_CHANGE_EVENT:
		IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_FIREWALL_CHANGE_EVENT\n");

		if(ip_type != IPA_IP_v4)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "iface_ul_firewall Addr = (0x%p)\n", &iface_ul_firewall);
			configure_v6_ul_firewall();
		}
		else
		{
			IPACM_LOG(IPACM_LOG_ERR, "IP type is not valid.\n");
		}
		break;
#endif
#endif
	case IPA_PRIVATE_SUBNET_CHANGE_EVENT:
		{
			ipacm_event_data_fid *data = (ipacm_event_data_fid *)param;
			/* internel event: data->if_index is ipa_if_index */
			if (data->if_index == ipa_if_num)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_PRIVATE_SUBNET_CHANGE_EVENT from itself posting, ignore\n");
				return;
			}
			else
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_PRIVATE_SUBNET_CHANGE_EVENT from other LAN iface \n");
#if defined(FEATURE_IPA_ANDROID) || defined(FEATURE_VLAN_MPDN)
				handle_private_subnet_android(IPA_IP_v4);
#endif
				IPACM_LOG(IPACM_LOG_DEBUG, " delete old private subnet rules, use new sets \n");
				return;
			}
		}
		break;

	case IPA_LAN_DELETE_SELF:
	{
		ipacm_event_data_fid *data = (ipacm_event_data_fid *)param;
		if(data->if_index == ipa_if_num)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_LAN_DELETE_SELF event.\n");
			IPACM_LOG(IPACM_LOG_DEBUG, "ipa_LAN (%s):ipa_index (%d) instance close \n", IPACM_Iface::ipacmcfg->iface_table[ipa_if_num].iface_name, ipa_if_num);
			/* posting link-up event for cradle use-case */
			if(is_mode_switch)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Posting IPA_USB_LINK_UP_EVENT event for (%s)\n", dev_name);
				ipacm_cmd_q_data evt_data;
				memset(&evt_data, 0, sizeof(evt_data));

				ipacm_event_data_fid *data_fid = NULL;
				data_fid = (ipacm_event_data_fid *)malloc(sizeof(ipacm_event_data_fid));
				if(data_fid == NULL)
				{
					IPACM_LOG(IPACM_LOG_ERR, "ERROR: unable to allocate memory for IPA_USB_LINK_UP_EVENT data_fid\n");
					return;
				}
				if(IPACM_Iface::ipa_get_if_index(dev_name, &(data_fid->if_index)))
				{
					IPACM_LOG(IPACM_LOG_ERR, "Error while getting interface index for %s device\n", dev_name);
				}
				evt_data.event = IPA_USB_LINK_UP_EVENT;
				evt_data.evt_data = data_fid;
				//IPACM_LOG(IPACM_LOG_DEBUG, "Posting event:%d\n", evt_data.event);
				IPACM_EvtDispatcher::PostEvt(&evt_data);
			}
#ifndef FEATURE_IPA_ANDROID
			if(rx_prop != NULL)
			{
				if(IPACM_Iface::ipacmcfg->getFltRuleCount(rx_prop->rx[0].src_pipe, IPA_IP_v4) != 0)
				{
					IPACM_LOG(IPACM_LOG_WARN, "### WARNING ### num ipv4 flt rules on client %d is not expected: %d expected value: 0\n",
						rx_prop->rx[0].src_pipe, IPACM_Iface::ipacmcfg->getFltRuleCount(rx_prop->rx[0].src_pipe, IPA_IP_v4));
				}
				if(IPACM_Iface::ipacmcfg->getFltRuleCount(rx_prop->rx[0].src_pipe, IPA_IP_v6) != 0)
				{
					IPACM_LOG(IPACM_LOG_WARN, "### WARNING ### num ipv6 flt rules on client %d is not expected: %d expected value: 0\n",
						rx_prop->rx[0].src_pipe, IPACM_Iface::ipacmcfg->getFltRuleCount(rx_prop->rx[0].src_pipe, IPA_IP_v6));
				}
			}
#endif
#ifdef FEATURE_ETH_BRIDGE_LE
			if (rx_prop != NULL)
			{
				if(IPACM_Iface::ipacmcfg->GetIPAVer() >= IPA_HW_None &&
					IPACM_Iface::ipacmcfg->GetIPAVer() < IPA_HW_v4_0)
				{
					/* Delete corresponding ipa_rm_resource_name of RX-endpoint after delete all IPV4V6 FT-rule */
					IPACM_LOG(IPACM_LOG_DEBUG, "dev %s delete producer dependency\n", dev_name);
					IPACM_LOG(IPACM_LOG_DEBUG, "depend Got pipe %d rm index : %d \n",rx_prop->rx[0].src_pipe,
						IPACM_Iface::ipacmcfg->ipa_client_rm_map_tbl[rx_prop->rx[0].src_pipe]);
						IPACM_Iface::ipacmcfg->DelRmDepend(IPACM_Iface::ipacmcfg->ipa_client_rm_map_tbl[rx_prop->rx[0].src_pipe]);
					IPACM_LOG(IPACM_LOG_DEBUG, "Finished delete dependency \n \n");
				}

				free(rx_prop);
				rx_prop = NULL;
			}
			if (tx_prop != NULL)
			{
				free(tx_prop);
				tx_prop = NULL;
			}
			if (iface_query != NULL)
			{
				free(iface_query);
				iface_query = NULL;
			}
#endif
			delete this;
		}
		break;
	}

	case IPA_ADDR_ADD_EVENT:
		{
			ipacm_event_data_addr *data = (ipacm_event_data_addr *)param;
			ipa_interface_index = iface_ipa_index_query(data->if_index);

			if ( (data->iptype == IPA_IP_v4 && data->ipv4_addr == 0) ||
					 (data->iptype == IPA_IP_v6 &&
						data->ipv6_addr[0] == 0 && data->ipv6_addr[1] == 0 &&
					  data->ipv6_addr[2] == 0 && data->ipv6_addr[3] == 0) )
			{
				IPACM_LOG(IPACM_LOG_ERR, "Invalid address, ignore IPA_ADDR_ADD_EVENT event\n");
				return;
			}
#if defined(FEATURE_L2TP) || defined(FEATURE_VLAN_MPDN)
			if(is_vlan_event(data->iface_name)) {
				if(data->iptype == IPA_IP_v6

					// for VLAN_MPDN we only have link local addresses
					&& (IPACM_Iface::ipacmcfg->is_unique_local_ipv6_addr(data->ipv6_addr) &&
						((IPACM_Iface::ipacmcfg->ipacm_l2tp_enable == IPACM_L2TP) ||
						(IPACM_Iface::ipacmcfg->ipacm_l2tp_enable == IPACM_L2TP_E2E))))
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "Got IPv6 new addr event for a vlan iface %s.\n", data->iface_name);
					IPACM_Iface::ipacmcfg->handle_vlan_iface_info(data);
					return;
				}
			}
#endif
			if (ipa_interface_index == ipa_if_num)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_ADDR_ADD_EVENT\n");

				/* only call ioctl for ODU iface with bridge mode */
				if(IPACM_Iface::ipacmcfg->ipacm_odu_enable == true && IPACM_Iface::ipacmcfg->ipacm_odu_router_mode == false
						&& ipa_if_cate == ODU_IF)
				{
					if((data->iptype == IPA_IP_v6) && (num_dft_rt_v6 == 0))
					{
						handle_addr_evt_odu_bridge(data);
					}
#if defined(FEATURE_IPA_ANDROID) || defined(FEATURE_VLAN_MPDN)
					if(IPACM_Iface::ipacmcfg->ipacm_mpdn_enable == TRUE)
					{
						handle_private_subnet_android(data->iptype);
					}
					else
					{
						handle_private_subnet(data->iptype);
					}
#else
					handle_private_subnet(data->iptype);
#endif
				}
				else
				{

					/* check v4 not setup before, v6 can have 2 iface ip */
					if( ((data->iptype != ip_type) && (ip_type != IPA_IP_MAX))
						|| ((data->iptype==IPA_IP_v6) && (num_dft_rt_v6!=MAX_DEFAULT_v6_ROUTE_RULES)))
					{
						IPACM_LOG(IPACM_LOG_DEBUG, "Got IPA_ADDR_ADD_EVENT ip-family:%d, v6 num %d, LAN ip_type:%d \n", data->iptype, num_dft_rt_v6, ip_type);
						if(handle_addr_evt(data) == IPACM_FAILURE)
						{
							IPACM_LOG(IPACM_LOG_ERR, "Failed handle_addr_evt for ip-family:%d\n",data->iptype);
							return;
						}
#if defined(FEATURE_IPA_ANDROID) || defined(FEATURE_VLAN_MPDN) || defined(FEATURE_L2TP)
						if (IPACM_Iface::ipacmcfg->ipacm_mpdn_enable == TRUE)
						{
							handle_private_subnet_android(data->iptype);
						}
						else
						{
#ifdef FEATURE_L2TP
							if ((IPACM_Iface::ipacmcfg->ipacm_l2tp_enable == IPACM_L2TP_E2E)
								&& (num_dft_rt_v6 == 1) && (data->iptype == IPA_IP_v6))
							{
								if(ipa_if_cate == ODU_IF)
								{
									install_l2tp_inner_private_subnet_flt_rule(); /* encapsulated IPv4 private subnet rule */
								}
							}
							handle_private_subnet(data->iptype);
#endif
						}
#else
						handle_private_subnet(data->iptype);
#endif
#ifdef FEATURE_VLAN_MPDN
						if(data->iptype == IPA_IP_v6)
						{
							/* if there are any v6 calls up, update rules */
							modify_ipv6_prefix_flt_rule();
						}

#endif

						if(IPACM_Wan::isWanUP(ipa_if_num))
						{
							if(data->iptype == IPA_IP_v4 || data->iptype == IPA_IP_MAX)
							{
								if(IPACM_Wan::backhaul_is_sta_mode == false)
								{
									if(!IPACM_Iface::ipacmcfg->iface_in_vlan_mode(dev_name))
									{
										ext_prop = IPACM_Iface::ipacmcfg->GetExtProp(IPA_IP_v4);
										handle_wan_up_ex(ext_prop, IPA_IP_v4,
											IPACM_Wan::getXlat_Mux_Id());
									}
								}
								else
								{
									if(!IPACM_Iface::ipacmcfg->iface_in_vlan_mode(dev_name))
									{
										handle_wan_up(IPA_IP_v4);
									}
								}
							}
						}
#ifdef FEATURE_VLAN_MPDN
#ifdef FEATURE_SOCKSv5
						/* handle socksv5 MPDN logic */
						else if(IPACM_Iface::ipacmcfg->ipacm_socksv5_enable)
						{
							if(IPACM_Wan::isWanUP(ipa_if_num) || IPACM_Wan::isVlanWanUP())
							{
								if(data->iptype == IPA_IP_v4 || data->iptype == IPA_IP_MAX)
								{
									if(IPACM_Wan::backhaul_is_sta_mode == false)
									{
										ext_prop = IPACM_Iface::ipacmcfg->GetExtProp(IPA_IP_v4);
										handle_wan_up_ex(ext_prop, IPA_IP_v4,
											IPACM_Wan::getXlat_Mux_Id());
									}
									else
									{
										handle_wan_up(IPA_IP_v4);
									}
								}
							}
						}
#endif //FEATURE_SOCKSv5
						if (IPACM_Iface::ipacmcfg->iface_in_vlan_mode(dev_name))
						{
							IPACM_LOG(IPACM_LOG_DEBUG, "Checking for V4 VLAN PDN\n");
							check_vlan_PDNUp(IPA_IP_v4);
						}

#endif //FEATURE_VLAN_MPDN

						if(IPACM_Wan::isWanUP_V6(ipa_if_num)) /* Modem v6 call is UP?*/
						{
#ifdef FEATURE_IPv6CT_DISABLED
#ifdef FEATURE_IPACM_UL_FIREWALL
							if(data->iptype == IPA_IP_v6)
								configure_v6_ul_firewall();
#endif //FEATURE_IPACM_UL_FIREWALL
#endif
							if((data->iptype == IPA_IP_v6 || data->iptype == IPA_IP_MAX) && num_dft_rt_v6 == 1)
							{
								memcpy(ipv6_prefix, IPACM_Wan::backhaul_ipv6_prefix, sizeof(ipv6_prefix));
#ifdef FEATURE_VLAN_MPDN
								modify_ipv6_prefix_flt_rule();
#else
								install_ipv6_prefix_flt_rule(data_wan->ipv6_prefix);
#endif
								if(IPACM_Wan::backhaul_is_sta_mode == false)
								{
									if(!IPACM_Iface::ipacmcfg->iface_in_vlan_mode(dev_name))
									{
										ext_prop = IPACM_Iface::ipacmcfg->GetExtProp(IPA_IP_v6);
										handle_wan_up_ex(ext_prop, IPA_IP_v6, 0);
									}
								}
								else
								{
									if(!IPACM_Iface::ipacmcfg->iface_in_vlan_mode(dev_name))
									{
										handle_wan_up(IPA_IP_v6);
									}
								}
							  }
						  }
#ifdef FEATURE_VLAN_MPDN
#ifdef FEATURE_SOCKSv5
						/* handle socksv5 MPDN logic */
						if(IPACM_Iface::ipacmcfg->ipacm_socksv5_enable)
						{
							if(IPACM_Wan::isWanUP_V6(ipa_if_num) ||  IPACM_Wan::isVlanWanUP_V6()) /* Modem v6 call is UP?*/
							{
#ifdef FEATURE_IPv6CT_DISABLED
#ifdef FEATURE_IPACM_UL_FIREWALL
								if(data->iptype == IPA_IP_v6)
									configure_v6_ul_firewall();
#endif //FEATURE_IPACM_UL_FIREWALL
#endif
								if((data->iptype == IPA_IP_v6 || data->iptype == IPA_IP_MAX) && num_dft_rt_v6 == 1)
								{
									memcpy(ipv6_prefix, IPACM_Wan::backhaul_ipv6_prefix, sizeof(ipv6_prefix));
									modify_ipv6_prefix_flt_rule();

									if(IPACM_Wan::backhaul_is_sta_mode == false)
									{
										ext_prop = IPACM_Iface::ipacmcfg->GetExtProp(IPA_IP_v6);
										handle_wan_up_ex(ext_prop, IPA_IP_v6, 0);
									}
									else
									{
										handle_wan_up(IPA_IP_v6);
									}
								}
							}
						}
#endif //FEATURE_SOCKSv5
						if(IPACM_Iface::ipacmcfg->iface_in_vlan_mode(dev_name))
						{
							IPACM_LOG(IPACM_LOG_DEBUG, "Checking for V6 VLAN PDN\n");
							check_vlan_PDNUp(IPA_IP_v6);
						}
#endif //FEATURE_VLAN_MPDN

						/* Post event to NAT */
						if (post_lan_up_event(data))
						{
							return;
						}

						IPACM_LOG(IPACM_LOG_INFO, "Finish handling IPA_ADDR_ADD_EVENT for ip-family(%d)\n", data->iptype);
					}

					IPACM_LOG(IPACM_LOG_DEBUG, "Finish handling IPA_ADDR_ADD_EVENT for ip-family(%d)\n", data->iptype);
					/* checking if SW-RT_enable */
					if (IPACM_Iface::ipacmcfg->ipa_sw_rt_enable == true)
					{
						/* handle software routing enable event*/
						IPACM_LOG(IPACM_LOG_DEBUG, "IPA_SW_ROUTING_ENABLE for iface: %s \n",IPACM_Iface::ipacmcfg->iface_table[ipa_if_num].iface_name);
						handle_software_routing_enable();
					}

				}
				/* Sending Getneigh to receive missing neighbor in case if missed early */
				IPACM_LOG(IPACM_LOG_DEBUG, "Query Getneigh for physical ifaces\n");
				ipa_nl_query_newneigh(AF_BRIDGE, dev_name);
				IPACM_LOG(IPACM_LOG_DEBUG, "Query Getneigh for v4\n");
				ipa_nl_query_newneigh(AF_INET, "bridge");
				IPACM_LOG(IPACM_LOG_DEBUG,"Query Getneigh for v6\n");
				ipa_nl_query_newneigh(AF_INET6, "bridge");
			}
		}
		break;
#ifdef FEATURE_IPA_ANDROID
	case IPA_HANDLE_WAN_UP_TETHER:
		IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_HANDLE_WAN_UP_TETHER event\n");

		data_wan_tether = (ipacm_event_iface_up_tehter*)param;
		if(data_wan_tether == NULL)
		{
			IPACM_LOG(IPACM_LOG_ERR, "No event data is found.\n");
			return;
		}
		IPACM_LOG(IPACM_LOG_DEBUG, "Backhaul is sta mode?%d, if_index_tether:%d tether_if_name:%s\n", data_wan_tether->is_sta,
					data_wan_tether->if_index_tether,
					IPACM_Iface::ipacmcfg->iface_table[data_wan_tether->if_index_tether].iface_name);
		if (data_wan_tether->if_index_tether == ipa_if_num)
		{
			if(ip_type == IPA_IP_v4 || ip_type == IPA_IP_MAX)
			{
				if(data_wan_tether->is_sta == false)
				{
					ext_prop = IPACM_Iface::ipacmcfg->GetExtProp(IPA_IP_v4);
					handle_wan_up_ex(ext_prop, IPA_IP_v4, 0);
				}
				else
				{
					handle_wan_up(IPA_IP_v4);
				}
			}
		}
		break;

	case IPA_HANDLE_WAN_UP_V6_TETHER:
		IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_HANDLE_WAN_UP_V6_TETHER event\n");

		data_wan_tether = (ipacm_event_iface_up_tehter*)param;
		if(data_wan_tether == NULL)
		{
			IPACM_LOG(IPACM_LOG_ERR, "No event data is found.\n");
			return;
		}
		IPACM_LOG(IPACM_LOG_DEBUG, "Backhaul is sta mode?%d, if_index_tether:%d tether_if_name:%s\n", data_wan_tether->is_sta,
					data_wan_tether->if_index_tether,
					IPACM_Iface::ipacmcfg->iface_table[data_wan_tether->if_index_tether].iface_name);
		if (data_wan_tether->if_index_tether == ipa_if_num)
		{
			if(ip_type == IPA_IP_v6 || ip_type == IPA_IP_MAX)
			{
					memcpy(ipv6_prefix, data_wan_tether->ipv6_prefix, sizeof(ipv6_prefix));
					install_ipv6_prefix_flt_rule(data_wan_tether->ipv6_prefix);
					if(data_wan_tether->is_sta == false)
					{
						ext_prop = IPACM_Iface::ipacmcfg->GetExtProp(IPA_IP_v6);
						handle_wan_up_ex(ext_prop, IPA_IP_v6, 0);
					}
					else
					{
						handle_wan_up(IPA_IP_v6);
					}
			}
		}
		break;

	case IPA_HANDLE_WAN_DOWN_TETHER:
		IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_HANDLE_WAN_DOWN_TETHER event\n");
		data_wan_tether = (ipacm_event_iface_up_tehter*)param;
		if(data_wan_tether == NULL)
		{
			IPACM_LOG(IPACM_LOG_ERR, "No event data is found.\n");
			return;
		}
		IPACM_LOG(IPACM_LOG_DEBUG, "Backhaul is sta mode?%d, if_index_tether:%d tether_if_name:%s\n", data_wan_tether->is_sta,
					data_wan_tether->if_index_tether,
					IPACM_Iface::ipacmcfg->iface_table[data_wan_tether->if_index_tether].iface_name);
		if (data_wan_tether->if_index_tether == ipa_if_num)
		{
			if(ip_type == IPA_IP_v4 || ip_type == IPA_IP_MAX)
			{
				handle_wan_down(data_wan_tether->is_sta);
			}
		}
		break;

	case IPA_HANDLE_WAN_DOWN_V6_TETHER:
		IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_HANDLE_WAN_DOWN_V6_TETHER event\n");
		data_wan_tether = (ipacm_event_iface_up_tehter*)param;
		if(data_wan_tether == NULL)
		{
			IPACM_LOG(IPACM_LOG_ERR, "No event data is found.\n");
			return;
		}
		IPACM_LOG(IPACM_LOG_DEBUG, "Backhaul is sta mode?%d, if_index_tether:%d tether_if_name:%s\n", data_wan_tether->is_sta,
					data_wan_tether->if_index_tether,
					IPACM_Iface::ipacmcfg->iface_table[data_wan_tether->if_index_tether].iface_name);
		if (data_wan_tether->if_index_tether == ipa_if_num)
		{
			/* clean up v6 RT rules*/
			IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_HANDLE_WAN_DOWN_V6_TETHER in LAN-instance and need clean up client IPv6 address \n");
			/* reset usb-client ipv6 rt-rules */
			handle_lan_client_reset_rt(IPA_IP_v6);

			if(ip_type == IPA_IP_v6 || ip_type == IPA_IP_MAX)
			{
				handle_wan_down_v6(data_wan_tether->is_sta);
			}
		}
		break;
#else
	case IPA_HANDLE_WAN_UP:
		IPACM_LOG(IPACM_LOG_INFO, "Received IPA_HANDLE_WAN_UP event\n");

		data_wan = (ipacm_event_iface_up*)param;
		if(data_wan == NULL)
		{
			IPACM_LOG(IPACM_LOG_ERR, "No event data is found.\n");
			return;
		}
		IPACM_LOG(IPACM_LOG_DEBUG, "Backhaul is sta mode?%d\n", data_wan->is_sta);
#ifdef FEATURE_VLAN_MPDN
		/* VLAN IFACES don't care about default route */
		if((IPACM_Iface::ipacmcfg->iface_in_vlan_mode(dev_name)) &&
			(IPACM_Iface::ipacmcfg->ipacm_mpdn_enable == TRUE))
		{
			return;
		}
#endif
		/* if dummy vlan present for iface, don't handle via default route */
		if (IPACM_Iface::ipacmcfg->is_added_vlan_iface(dev_name))
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Iface in dumm VLAN do not handle default route\n");
			return;
		}

		if(ip_type == IPA_IP_v4 || ip_type == IPA_IP_MAX)
		{
			if(data_wan->is_sta == false)
			{
				if(!IPACM_Iface::ipacmcfg->iface_in_vlan_mode(dev_name))
				{
					ext_prop = IPACM_Iface::ipacmcfg->GetExtProp(IPA_IP_v4);
					handle_wan_up_ex(ext_prop, IPA_IP_v4, data_wan->xlat_mux_id);
				}
			}
			else
			{
				/* add support for handling default route to WIFI backhaul on vlan case Need to protect with xml entry */
				if(IPACM_Iface::ipacmcfg->iface_in_vlan_mode(dev_name))
				{
					uint16_t vid[IPA_MAX_NUM_OFFLOAD_VLANS] = {0};
					if (IPACM_Iface::ipacmcfg->get_iface_vlan_ids(dev_name, vid))
					{
						IPACM_LOG(IPACM_LOG_ERR, "failed getting vlan ids for iface %s\n", dev_name);
						return;
					}

					handle_wan_up(IPA_IP_v4, vid[0]);
					IPACM_LOG(IPACM_LOG_DEBUG, "Recieved vid %d\n", vid[0]);
				}
				else
				{
					handle_wan_up(IPA_IP_v4);
				}
			}
		}
		break;

	case IPA_HANDLE_WAN_UP_V6:
		IPACM_LOG(IPACM_LOG_INFO, "Received IPA_HANDLE_WAN_UP_V6 event\n");

		data_wan = (ipacm_event_iface_up*)param;
		if(data_wan == NULL)
		{
			IPACM_LOG(IPACM_LOG_ERR, "No event data is found.\n");
			return;
		}
		IPACM_LOG(IPACM_LOG_DEBUG, "Backhaul is sta mode?%d\n", data_wan->is_sta);
#ifdef FEATURE_VLAN_MPDN
		/* VLAN IFACES don't care about default route */
		if((IPACM_Iface::ipacmcfg->iface_in_vlan_mode(dev_name)) &&
			(IPACM_Iface::ipacmcfg->ipacm_mpdn_enable == TRUE))
		{
			return;
		}
#endif
		/* if dummy vlan present for iface, don't handle via default route */
		if (IPACM_Iface::ipacmcfg->is_added_vlan_iface(dev_name))
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Iface in dumm VLAN do not handle default route\n");
			return;
		}

		if(ip_type == IPA_IP_v6 || ip_type == IPA_IP_MAX)
		{
#ifdef FEATURE_IPv6CT_DISABLED
#ifdef FEATURE_IPACM_UL_FIREWALL
			configure_v6_ul_firewall();
#endif //FEATURE_IPACM_UL_FIREWALL
#endif
			memcpy(ipv6_prefix, data_wan->ipv6_prefix, sizeof(ipv6_prefix));
#ifdef FEATURE_VLAN_MPDN
			modify_ipv6_prefix_flt_rule();
#else
			install_ipv6_prefix_flt_rule(data_wan->ipv6_prefix);
#endif
			if(data_wan->is_sta == false)
			{
				if(!IPACM_Iface::ipacmcfg->iface_in_vlan_mode(dev_name))
				{
					ext_prop = IPACM_Iface::ipacmcfg->GetExtProp(IPA_IP_v6);
					handle_wan_up_ex(ext_prop, IPA_IP_v6, 0);
				}
			}
			else
			{
				/* add support for handling default route to WIFI backhaul on vlan case Need to protect with xml entry */
				if(IPACM_Iface::ipacmcfg->iface_in_vlan_mode(dev_name))
				{
					uint16_t vid[IPA_MAX_NUM_OFFLOAD_VLANS];
					if (IPACM_Iface::ipacmcfg->get_iface_vlan_ids(dev_name, vid))
					{
						IPACM_LOG(IPACM_LOG_ERR, "failed getting vlan ids for iface %s\n", dev_name);
						return;
					}
					handle_wan_up(IPA_IP_v6, vid[0]);
				}
				else
				{
					handle_wan_up(IPA_IP_v6);
				}
			}

			if(handle_neigh_cache_ops(POST_NEIGH_CLIENT_IP_ADD_EVT, data_wan->ipv6_prefix) == IPACM_SUCCESS)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Posted Neighbor event from neigh cache with prefix 0x%08x:%08x\n",
					data_wan->ipv6_prefix[0],data_wan->ipv6_prefix[1]);
			}
		}
		break;

	case IPA_HANDLE_WAN_DOWN:
		IPACM_LOG(IPACM_LOG_INFO, "Received IPA_HANDLE_WAN_DOWN event\n");
		data_wan = (ipacm_event_iface_up*)param;
		if(data_wan == NULL)
		{
			IPACM_LOG(IPACM_LOG_ERR, "No event data is found.\n");
			return;
		}
		IPACM_LOG(IPACM_LOG_DEBUG, "Backhaul is sta mode?%d\n", data_wan->is_sta);
#ifdef FEATURE_VLAN_MPDN
		/* VLAN IFACES don't care about default route */
		if(IPACM_Iface::ipacmcfg->iface_in_vlan_mode(dev_name) &&
			(IPACM_Iface::ipacmcfg->ipacm_mpdn_enable == TRUE ||
			IPACM_Wan::isVlanWanUP()))
		{
			/* add support for handling default route to WIFI backhaul on vlan case Need to protect with xml entry */
			IPACM_LOG(IPACM_LOG_DEBUG, "IF %s is vlan IF\n", dev_name);
			return;
		}
#endif
		/* if dummy vlan present for iface, don't handle via default route */
		if (IPACM_Iface::ipacmcfg->is_added_vlan_iface(dev_name))
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Iface in dumm VLAN do not handle default route\n");
			return;
		}

		if(ip_type == IPA_IP_v4 || ip_type == IPA_IP_MAX)
		{
			handle_wan_down(data_wan->is_sta, data_wan->mux_id);
		}
		break;

	case IPA_HANDLE_WAN_DOWN_V6:
		IPACM_LOG(IPACM_LOG_INFO, "Received IPA_HANDLE_WAN_DOWN_V6 event\n");
		data_wan = (ipacm_event_iface_up*)param;
		if(data_wan == NULL)
		{
			IPACM_LOG(IPACM_LOG_ERR, "No event data is found.\n");
			return;
		}
		/* clean up v6 RT rules*/
		IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_WAN_V6_DOWN in LAN-instance and need clean up client IPv6 address \n");
#ifdef FEATURE_VLAN_MPDN
		/* VLAN IFACES don't care about default route */
		if(IPACM_Iface::ipacmcfg->iface_in_vlan_mode(dev_name) &&
			(IPACM_Iface::ipacmcfg->ipacm_mpdn_enable == TRUE ||
			IPACM_Wan::isVlanWanUP_V6()))
		{
			/* add support for handling default route to WIFI backhaul on vlan case Need to protect with xml entry */
			IPACM_LOG(IPACM_LOG_DEBUG, "IF %s is vlan IF\n", dev_name);
			return;
		}
#endif
		/* if dummy vlan present for iface, don't handle via default route */
		if (IPACM_Iface::ipacmcfg->is_added_vlan_iface(dev_name))
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Iface in dumm VLAN do not handle default route\n");
			return;
		}

		/* reset usb-client ipv6 rt-rules */
		handle_lan_client_reset_rt(IPA_IP_v6);
		if(handle_neigh_cache_ops(NEIGH_CLIENT_DEL_PREFIX, data_wan->ipv6_prefix) == IPACM_SUCCESS)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Deleted ipv6 address from neigh cache with prefix 0x%08x:%08x\n",
				data_wan->ipv6_prefix[0],data_wan->ipv6_prefix[1]);
		}

		IPACM_LOG(IPACM_LOG_DEBUG, "Backhaul is sta mode?%d\n", data_wan->is_sta);
		if(ip_type == IPA_IP_v6 || ip_type == IPA_IP_MAX)
		{
#ifdef FEATURE_UL_FIREWALL
			// pdn is down, disable its Q6 UL firewall and reconfigure for all others
			disable_dft_firewall_rules_ul_ex(0);
#ifdef FEATURE_IPv6CT_DISABLED
			configure_v6_ul_firewall();
#endif
#endif
			handle_wan_down_v6(data_wan->is_sta);
		}
		break;
#endif

	case IPA_LAN_CLIENT_ADD_EVENT:
		{
			ipacm_event_data_all *data = (ipacm_event_data_all *)param;
			IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_LAN_CLIENT_ADD_EVENT event \n");
			ipa_interface_index = iface_ipa_index_query(data->if_index);
			IPACM_LOG(IPACM_LOG_DEBUG, "check iface %s category: %d\n", dev_name, ipa_if_cate);
			if(ipa_interface_index == ipa_if_num)
			{
				/* first construc ETH full header */
				if (handle_eth_hdr_init(data->mac_addr) == IPACM_FAILURE)
				{
					IPACM_LOG(IPACM_LOG_ERR, "Failed to create header and No event IPA_ETH_BRIDGE_CLIENT_ADD posted.\n");
					return;
				}
				IPACM_LOG(IPACM_LOG_DEBUG, "construct ETH header and route rules \n");
				IPACM_LOG(IPACM_LOG_DEBUG, "Posting IPA_ETH_BRIDGE_CLIENT_ADD for Static IP MaC:0x%x iface_name: %s\n",data->mac_addr,data->iface_name);
				eth_bridge_post_event(IPA_ETH_BRIDGE_CLIENT_ADD, IPA_IP_MAX, data->mac_addr, NULL, data->iface_name);
				eth_bridge_post_event(IPA_CLIENT_CROSS_PRC_CTX, IPA_IP_MAX, data->mac_addr, NULL, data->iface_name, NULL);
				IPACM_LOG(IPACM_LOG_DEBUG, "Handled IPA_LAN_CLIENT_ADD_EVENT event \n");
			}
		}
		break;

	case IPA_LAN_CLIENT_DEL_EVENT:
		{
			ipacm_event_data_all *data = (ipacm_event_data_all *)param;
			uint16_t vlan_id = 0;
			if(IPACM_Iface::ipacmcfg->iface_in_vlan_mode(dev_name) && is_vlan_event(data->iface_name) && IPACM_Iface::ipacmcfg->get_vlan_id(data->iface_name, &vlan_id))
			{
				IPACM_LOG(IPACM_LOG_ERR, "failed to get iface vlan ID\n");
			}
			ipa_interface_index = iface_ipa_index_query(data->if_index);
			IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_LAN_CLIENT_DEL_EVENT event \n");
			IPACM_LOG(IPACM_LOG_DEBUG, "check iface %s category: %d\n", dev_name, ipa_if_cate);
			if(ipa_interface_index == ipa_if_num || (IPACM_Iface::ipacmcfg->iface_in_vlan_mode(dev_name) && is_vlan_event(data->iface_name)))
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "LAN iface delete client \n");
				handle_eth_client_down_evt(data->mac_addr, vlan_id, data);
				IPACM_LOG(IPACM_LOG_DEBUG, "Posting IPA_ETH_BRIDGE_CLIENT_DEL for Static IP MaC:0x%x iface_name: %s\n",data->mac_addr,data->iface_name);
				eth_bridge_post_event(IPA_ETH_BRIDGE_CLIENT_DEL, data->iptype, data->mac_addr, NULL, data->iface_name, vlan_id);
				IPACM_LOG(IPACM_LOG_DEBUG, "Handled IPA_LAN_CLIENT_DEL_EVENT event ip-type:%d\n",data->iptype);
			}
		}
		break;


	case IPA_NEIGH_CLIENT_IP_ADDR_ADD_EVENT:
		{
			int eth_index  = -1;
			uint16_t vlan_id = 0;
			uint8_t priority = 0;
#if defined(FEATURE_IPACM_PER_CLIENT_STATS) && defined(IPA_HW_FNR_STATS)
			int retval;
#endif //IPA_HW_FNR_STATS
			ipacm_event_data_all *data = (ipacm_event_data_all *)param;
			ipa_interface_index = iface_ipa_index_query(data->if_index);
			IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_NEIGH_CLIENT_IP_ADDR_ADD_EVENT event \n");
			IPACM_LOG(IPACM_LOG_DEBUG, "check iface %s category: %d\n", dev_name, ipa_if_cate);
			if (ipa_interface_index == ipa_if_num && ipa_if_cate == ODU_IF)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "ODU iface got v4-ip \n");
				/* first construc ODU full header */
				if ((ipv4_header_set == false) && (ipv6_header_set == false))
				{
					/* construct ODU RT tbl */
					handle_odu_hdr_init(data->mac_addr);
					if (IPACM_Iface::ipacmcfg->ipacm_odu_embms_enable == true)
					{
						handle_odu_route_add();
						IPACM_LOG(IPACM_LOG_DEBUG, "construct ODU header and route rules, embms_flag (%d) \n", IPACM_Iface::ipacmcfg->ipacm_odu_embms_enable);
					}
					else
					{
						IPACM_LOG(IPACM_LOG_DEBUG, "construct ODU header only, embms_flag (%d) \n", IPACM_Iface::ipacmcfg->ipacm_odu_embms_enable);
					}
				}
				/* if ODU in bridge mode, directly return */
				if(IPACM_Iface::ipacmcfg->ipacm_odu_router_mode == false)
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "ODU is in bridge mode, no action \n");
					return;
				}
			}

			if(ipa_interface_index == ipa_if_num)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "ETH iface got client \n");
#ifdef FEATURE_VLAN_MPDN
				if(IPACM_Iface::ipacmcfg->iface_in_vlan_mode(dev_name))
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "physical iface in vlan mode got neighbor event with iptype %d, ip4 0x%X, ip6 pref [0x%X] [0x%X]\n",
						data->iptype, data->ipv4_addr, data->ipv6_addr[0], data->ipv6_addr[1]);
					IPACM_LOG(IPACM_LOG_DEBUG, "ignoring non vlan neighbor event for vlan device\n");
					return;
				}
#endif

				/* Non Vlan with dummy VLAN handling */
				if (IPACM_Iface::ipacmcfg->is_added_vlan_iface(data->iface_name))
				{
					handle_vlan_neighbor(data);
				}
				else
				{
					/* Associate with IP and construct RT-rule */
					if (handle_eth_client_ipaddr(data) == IPACM_FAILURE)
					{
						IPACM_LOG(IPACM_LOG_DEBUG, "Failed handle_eth_client_ipaddr\n");
						return;
					}
#ifdef FEATURE_IPACM_PER_CLIENT_STATS
					if (IPACM_Iface::ipacmcfg->ipacm_lan_stats_enable == false)
#endif
					{
						handle_eth_client_route_rule(data->mac_addr, data->iptype);
						install_all_qos_route_rule(data->mac_addr, 0, data->ipv6_addr);
						IPACM_Iface::ipacmcfg->AddNatIfaces(data->iface_name);
						/* Add NAT rules after RT rules are set */
						HandleNeighIpAddrAddEvt(data);
					}
#ifdef FEATURE_IPACM_PER_CLIENT_STATS
					else
					{
#ifdef IPA_HW_FNR_STATS
						if (IPACM_Iface::ipacmcfg->hw_fnr_stats_support) {
							eth_index = get_eth_client_index(data->mac_addr);
							retval = handle_eth_client_route_rule_ext_v2(data->mac_addr, data->iptype,
								get_client_memptr(eth_client, eth_index)->dl_cnt_idx);
							HandleNeighIpAddrAddEvt(data);
							IPACM_LOG(IPACM_LOG_DEBUG, "Route install retval = %d\n", retval);
						}
						else
#endif //IPA_HW_FNR_STATS
						{
							handle_eth_client_route_rule_ext(data->mac_addr, data->iptype);
							HandleNeighIpAddrAddEvt(data);
						}
						install_all_qos_route_rule(data->mac_addr, 0, data->ipv6_addr);
					}
#endif
				}
			}
#ifdef FEATURE_L2TP
			if((IPACM_Iface::ipacmcfg->ipacm_l2tp_enable == IPACM_L2TP_E2E ||
				IPACM_Iface::ipacmcfg->ipacm_l2tp_enable == IPACM_L2TP) &&
				IPACM_Iface::ipacmcfg->check_l2tp_iface(data->iface_name) && ipa_if_cate == ODU_IF)
			{
				if(IPACM_Iface::ipacmcfg->ipacm_mpdn_enable)
				{
					/* Add private subnet info for v4 case and post VLAN_PDN_EVENT for v6 case */
					handle_vlan_neighbor(data);
				}
				else
				{
					handle_l2tp_neigh(data);
				}
			}
#endif
#if defined(FEATURE_L2TP) || defined(FEATURE_VLAN_MPDN)
			if(IPACM_Iface::ipacmcfg->iface_in_vlan_mode(dev_name) && is_vlan_event(data->iface_name))
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "vlan neighbor event for iface %s\n", data->iface_name);
				/* in VLAN_MPDN we handle all VLAN neighbors */
				if((IPACM_Iface::ipacmcfg->ipacm_l2tp_enable == IPACM_L2TP_E2E ||
					IPACM_Iface::ipacmcfg->ipacm_l2tp_enable == IPACM_L2TP) &&
					data->iptype == IPA_IP_v6 && IPACM_Iface::ipacmcfg->is_unique_local_ipv6_addr(data->ipv6_addr))
				{
					IPACM_Iface::ipacmcfg->handle_vlan_client_info(data);
					IPACM_LOG(IPACM_LOG_DEBUG, "ipacm_socksv5_enable %d\n", IPACM_Iface::ipacmcfg->ipacm_socksv5_enable);
				}

				IPACM_LOG(IPACM_LOG_DEBUG, "construct DL rt-rule for socksv5 MPDN clients\n");
				handle_vlan_neighbor(data);
#ifdef IPA_VLAN_PRIORITY
				IPACM_Iface::ipacmcfg->get_vlan_id(data->iface_name, &vlan_id, &priority);
#else
				IPACM_Iface::ipacmcfg->get_vlan_id(data->iface_name, &vlan_id);
#endif
			}
#endif
			if(!vlan_id)
			{
				eth_index = get_eth_client_index(data->mac_addr);
			}
			else
			{
				eth_index = get_eth_client_index(data->mac_addr, vlan_id);
				IPACM_LOG(IPACM_LOG_DEBUG, "Got eth index %d for lan %d\n", eth_index, vlan_id);
			}
			if (eth_index == IPACM_INVALID_INDEX)
			{
				IPACM_LOG(IPACM_LOG_ERR, "eth client not found/attached \n");
				return;
			}
			get_client_memptr(eth_client, eth_index)->if_index = data->if_index;
			get_client_memptr(eth_client, eth_index)->if_index_set = true;
			return;
		}
		break;

	case IPA_NEIGH_CLIENT_IP_ADDR_DEL_EVENT:
		{
			ipacm_event_data_all *data = (ipacm_event_data_all *)param;
			ipa_interface_index = iface_ipa_index_query(data->if_index);

			IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_NEIGH_CLIENT_IP_ADDR_DEL_EVENT event. \n");
			IPACM_LOG(IPACM_LOG_DEBUG, "check iface %s category: %d\n", dev_name, ipa_if_cate);
			/* if ODU in bridge mode, directly return */
			if (ipa_if_cate == ODU_IF && IPACM_Iface::ipacmcfg->ipacm_odu_router_mode == false)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "ODU is in bridge mode, no action \n");
				return;
			}

			if (ipa_interface_index == ipa_if_num
#ifdef FEATURE_L2TP
				|| ((IPACM_Iface::ipacmcfg->ipacm_l2tp_enable == IPACM_L2TP_E2E ||
					IPACM_Iface::ipacmcfg->ipacm_l2tp_enable == IPACM_L2TP) &&
					IPACM_Iface::ipacmcfg->check_l2tp_iface(data->iface_name) && ipa_if_cate == ODU_IF)
#endif
#ifdef FEATURE_VLAN_MPDN
				|| ((IPACM_Iface::ipacmcfg->ipacm_mpdn_enable == TRUE) &&
						is_vlan_event(data->iface_name))
#endif
				)
			{
				if (
#ifdef FEATURE_L2TP
					!IPACM_Iface::ipacmcfg->check_l2tp_iface(data->iface_name) &&
#endif
#ifdef FEATURE_VLAN_MPDN
					(IPACM_Iface::ipacmcfg->ipacm_mpdn_enable)
					||
#endif
					(ipa_interface_index == ipa_if_num)
					)
				{
					uint16_t vlan_id = 0;

					if (data->iptype == IPA_IP_v6)
					{
						handle_del_ipv6_addr(data);
						return;
					}
#ifdef FEATURE_VLAN_MPDN
					if((IPACM_Iface::ipacmcfg->ipacm_mpdn_enable == TRUE) &&
						is_vlan_event(data->iface_name))
					{
						IPACM_LOG(IPACM_LOG_DEBUG, "handling vlan ETH client del v4 ip address for iface %s\n",
							data->iface_name);
						if(IPACM_Iface::ipacmcfg->get_vlan_id(data->iface_name, &vlan_id))
						{
							IPACM_LOG(IPACM_LOG_ERR, "failed getting vlan id for iface %s\n",
								data->iface_name);
							return;
						}
					}
#endif
					IPACM_LOG(IPACM_LOG_DEBUG, "LAN iface delete client \n");
					/* Delete QOS rules. */
					if (IPACM_Iface::ipacmcfg->ipacm_qos_enable) {
						delete_client_qos_rule(data->mac_addr, vlan_id, IPA_IP_v4, NULL);
						delete_client_qos_rule(data->mac_addr, vlan_id, IPA_IP_v6, NULL);
					}
					handle_eth_client_down_evt(data->mac_addr, vlan_id, data);
					eth_bridge_post_event(IPA_ETH_BRIDGE_CLIENT_DEL, IPA_IP_MAX, data->mac_addr, NULL, data->iface_name, vlan_id);
				}
#ifdef FEATURE_L2TP
				else
				{

					if (IPACM_Iface::ipacmcfg->ipacm_l2tp_enable == IPACM_L2TP &&
						data->iptype == IPA_IP_v4)
					{
						eth_bridge_post_event(IPA_ETH_BRIDGE_CLIENT_DEL,
							data->iptype, data->mac_addr, NULL, data->iface_name);
					}

					if((IPACM_Iface::ipacmcfg->ipacm_l2tp_enable == IPACM_L2TP_E2E)
#ifndef IPA_L2TP_TUNNEL_UDP
						&& data->iptype == IPA_IP_v4
#endif
						)
					{
						uninstall_l2tp_rules(data);
					}
					/* we are handling all del neighbors in l2tp */
					if((IPACM_Iface::ipacmcfg->ipacm_l2tp_enable == IPACM_L2TP_E2E ||
						IPACM_Iface::ipacmcfg->ipacm_l2tp_enable == IPACM_L2TP) &&
						data->iptype == IPA_IP_v6 && IPACM_Iface::ipacmcfg->is_unique_local_ipv6_addr(data->ipv6_addr))
					{
						IPACM_Iface::ipacmcfg->del_l2tp_vlan_client_info(data);
						IPACM_LOG(IPACM_LOG_DEBUG, "del_l2tp_vlan_client_info from l2tp vlan list\n");
					}
				}
#endif
				return;
			}
		}
		break;

#ifdef FEATURE_SOCKSv5
	case IPA_HANDLE_SOCKSv5_READY:
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_HANDLE_SOCKSv5_READY %d\n", IPA_HANDLE_SOCKSv5_READY);
			ipa_socksv5_msg  *data_evt_conn = (ipa_socksv5_msg  *)param;
			add_socksv5_flt_rule(data_evt_conn);
		}
		break;

	case IPA_HANDLE_SOCKSv5_DOWN:
		IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_HANDLE_SOCKSv5_DOWN, %d\n", IPA_HANDLE_SOCKSv5_DOWN);
		del_socksv5_flt_rule();
		break;
#endif

	case IPA_SW_ROUTING_ENABLE:
		IPACM_LOG(IPACM_LOG_INFO, "Received IPA_SW_ROUTING_ENABLE\n");
		/* handle software routing enable event*/
		handle_software_routing_enable();
		break;

	case IPA_SW_ROUTING_DISABLE:
		IPACM_LOG(IPACM_LOG_INFO, "Received IPA_SW_ROUTING_DISABLE\n");
		/* handle software routing disable event*/
		handle_software_routing_disable();
		break;

	case IPA_CRADLE_WAN_MODE_SWITCH:
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_CRADLE_WAN_MODE_SWITCH event.\n");
		ipacm_event_cradle_wan_mode* wan_mode = (ipacm_event_cradle_wan_mode*)param;
		if(wan_mode == NULL)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Event data is empty.\n");
			return;
		}

		if(wan_mode->cradle_wan_mode == BRIDGE)
		{
			handle_cradle_wan_mode_switch(true);
		}
		else
		{
			handle_cradle_wan_mode_switch(false);
		}
	}
	break;

	case IPA_TETHERING_STATS_UPDATE_EVENT:
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_TETHERING_STATS_UPDATE_EVENT event.\n");
		if (IPACM_Wan::isWanUP(ipa_if_num) || IPACM_Wan::isWanUP_V6(ipa_if_num))
		{
			if(IPACM_Wan::backhaul_is_sta_mode == false) /* LTE */
			{
				ipa_get_data_stats_resp_msg_v01 *data = (ipa_get_data_stats_resp_msg_v01 *)param;
				IPACM_LOG(IPACM_LOG_DEBUG,"Received IPA_TETHERING_STATS_UPDATE_STATS ipa_stats_type: %d\n",data->ipa_stats_type);
				IPACM_LOG(IPACM_LOG_DEBUG,"Received %d UL, %d DL pipe stats\n",data->ul_src_pipe_stats_list_len,
					data->dl_dst_pipe_stats_list_len);
				if (data->ipa_stats_type != QMI_IPA_STATS_TYPE_PIPE_V01)
				{
					IPACM_LOG(IPACM_LOG_ERR, "not valid pipe stats enum(%d)\n", data->ipa_stats_type);
					return;
				}
				handle_tethering_stats_event(data);
			}
		}
	}
	break;

#ifdef FEATURE_IPACM_PER_CLIENT_STATS
	/* QCMAP sends this event whenever a client is connected. */
	case IPA_LAN_CLIENT_CONNECT_EVENT:
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Got LAN client connect event\n");
			ipacm_event_data_mac *data = (ipacm_event_data_mac *)param;
			if (!IPACM_Iface::ipacmcfg->ipacm_lan_stats_enable)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "LAN stats functionality is not enabled, ignore IPA_LAN_CLIENT_CONNECT_EVENT.\n");
				return;
			}
			IPACM_Lan::handle_stats_client_connect(data->if_index, data->mac_addr);
		}
		break;
	/* QCMAP sends this event whenever a client is disconnected. */
	case IPA_LAN_CLIENT_DISCONNECT_EVENT:
		{
			ipacm_event_data_mac *data = (ipacm_event_data_mac *)param;
			if (!IPACM_Iface::ipacmcfg->ipacm_lan_stats_enable)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "LAN stats functionality is not enabled, ignore IPA_LAN_CLIENT_DISCONNECT_EVENT.\n");
				return;
			}
			ipa_interface_index = iface_ipa_index_query(data->if_index);
			if (ipa_interface_index == ipa_if_num)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_LAN_CLIENT_DISCONNECT_EVENT\n");
				IPACM_Lan::handle_lan_client_disconnect(data->mac_addr);
			}
		}
		break;
#endif
#ifdef FEATURE_VLAN_MPDN
	case IPA_PREFIX_CHANGE_EVENT:
		{
			ipacm_event_data_fid *data = (ipacm_event_data_fid *)param;

			IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_LAN_CLIENT_CONNECT_EVENT\n");
			if(ipa_if_num != data->if_index)
				modify_ipv6_prefix_flt_rule();
			else
				IPACM_LOG(IPACM_LOG_DEBUG, "matching if index %d, ignoring\n", ipa_if_num);
		}
		break;
	case IPA_HANDLE_WAN_VLAN_PDN_UP:
		{
			ipacm_event_vlan_pdn *data = (ipacm_event_vlan_pdn *)param;
			bool set_mux = true;

			IPACM_LOG(IPACM_LOG_INFO, "Received IPA_HANDLE_WAN_VLAN_PDN_UP for VID %d, iptype %d\n",
				data->VlanID,
				data->iptype);
			if(is_vlan_IF(data->VlanID)
#ifdef IPA_L2TP_TUNNEL_UDP
				|| IPACM_Iface::ipacmcfg->check_l2tp_bridge_vlan_id(data->VlanID)
#endif
				)
			{
				if(data->iptype == IPA_IP_v6)
				{
					/* new prefix was added - update flt rules */
					modify_ipv6_prefix_flt_rule();
#ifdef FEATURE_IPv6CT_DISABLED
#ifdef FEATURE_IPACM_UL_FIREWALL
					configure_v6_ul_firewall();
#endif
#endif
				}
				if(is_mux_up(data->mux_id, data->iptype, data->VlanID))
				{
					set_mux = false;
				}
				handle_vlan_pdn_up(data, set_mux);
			}
		}
		break;
	case IPA_HANDLE_WAN_VLAN_PDN_DOWN:
		{
			uint16_t vlan_id = 0;
			ipacm_event_vlan_pdn *data = (ipacm_event_vlan_pdn *)param;

			IPACM_LOG(IPACM_LOG_INFO, "Received IPA_HANDLE_WAN_VLAN_PDN_DOWN for VID %d, iptype %d\n",
				data->VlanID,
				data->iptype);
			/* VlanID 0 is using to make VLAN_PDN_DOWN for all VLANs */
			if(!data->VlanID ||is_vlan_IF(data->VlanID)
#ifdef IPA_L2TP_TUNNEL_UDP
				|| IPACM_Iface::ipacmcfg->check_l2tp_bridge_vlan_id(data->VlanID)
#endif
				)
			{
#ifdef FEATURE_IPACM_UL_FIREWALL
				if(data->iptype == IPA_IP_v6)
				{
					// vlan pdn is down, disable its Q6 UL firewall and reconfigure.
					disable_dft_firewall_rules_ul_ex(data->VlanID);
#ifdef FEATURE_IPv6CT_DISABLED
					configure_v6_ul_firewall();
#endif
				}
#endif
				handle_vlan_pdn_down(data);
				if(((data->iptype == IPA_IP_v6 || data->iptype == IPA_IP_MAX)))
				{
					it = neigh_cache.begin();
					while (it != neigh_cache.end())
					{
						if ((it->ipv6_addr[0] == data->ipv6_prefix[0]) && (it->ipv6_addr[1] == data->ipv6_prefix[1]))
						{
							/* In both LTE and WLAN down receiving vlan id 0 but as
							prefix is different clearing neigh cache entry for prefix*/
							if(data->VlanID == 0)
							{
								it = neigh_cache.erase(it);
							}
							else if(data->VlanID != 0)
							{
								vlan_id = 0;
								if(IPACM_Iface::ipacmcfg->get_vlan_id(it->iface_name, &vlan_id))
								{
									IPACM_LOG(IPACM_LOG_ERR, "failed to get iface vlan ID\n");
									it++;
									continue;
								}

								if(data->VlanID == vlan_id)
								{
									it = neigh_cache.erase(it);
								}
								else
								{
									it++;
								}
							}
						}
						else
							it++;
					}
				}
			}
		}
		break;
#endif
	case IPA_NOTIFY_VLAN_UP:
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_NOTIFY_VLAN_UP\n");
			vlan_data = (ipacm_event_data_vlan *)param;
			if(is_vlan_IF(vlan_data->vlan_id))
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Check any missed v4 VLAN handling in v4 new ADDR\n");
				check_vlan_PDNUp(IPA_IP_v4);
				IPACM_LOG(IPACM_LOG_DEBUG, "Check any missed v6 VLAN handling in v6 new ADDR\n");
				check_vlan_PDNUp(IPA_IP_v6);
			}
		}
		break;

	case IPA_NOTIFY_VLAN_DOWN:
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_NOTIFY_VLAN_DOWN\n");
			del_vlan_info = (vlan_iface_info *)param;
			if(!del_vlan_info)
			{
				IPACM_LOG(IPACM_LOG_ERR, "Received empty vlan iface down info\n");
				return;
			}
			if(is_iface_or_subiface_of(del_vlan_info->vlan_iface_name, dev_name))
			{
				int cnt;
				int num_eth_client_tmp = num_eth_client;
				IPACM_LOG(IPACM_LOG_DEBUG, "%d VLAN iface found on %s iface \n", del_vlan_info->vlan_id,  dev_name);
				for(cnt = 0; cnt < num_eth_client_tmp; cnt++)
				{
					if(get_client_memptr(eth_client, cnt)->vlan_id ==  del_vlan_info->vlan_id)
					{
						IPACM_LOG(IPACM_LOG_DEBUG, "deleting vlan %d info with MAC %02x:%02x:%02x:%02x:%02x:%02x\n",del_vlan_info->vlan_id,
							get_client_memptr(eth_client, cnt)->mac[0],
							get_client_memptr(eth_client, cnt)->mac[1],
							get_client_memptr(eth_client, cnt)->mac[2],
							get_client_memptr(eth_client, cnt)->mac[3],
							get_client_memptr(eth_client, cnt)->mac[4],
							get_client_memptr(eth_client, cnt)->mac[5]);
						handle_eth_client_down_evt(get_client_memptr(eth_client, cnt)->mac, del_vlan_info->vlan_id);
					}
				}
			}
		}
		break;

	/* only need for vlan supported lan instance */
	case IPA_HANDLE_WAN_ADDR_ADD_V6:
		{
			data_wan = (ipacm_event_iface_up*)param;
			if(data_wan == NULL)
			{
				IPACM_LOG(IPACM_LOG_ERR, "No event data is found.\n");
				break;
			}
#ifdef FEATURE_VLAN_MPDN
			/* non VLAN IFACES will receive WAN_UP from wan instance */
			if((!IPACM_Iface::ipacmcfg->ipacm_mpdn_enable) ||
				(!IPACM_Iface::ipacmcfg->iface_in_vlan_mode(dev_name)))
				break;
#endif
			if(data_wan->vlanID > 0)
			{
				for(clnt_indx = 0; clnt_indx < num_eth_client; clnt_indx++)
				{
					if(get_client_memptr(eth_client, clnt_indx)->vlan_id == data_wan->vlanID)
					{
						IPACM_LOG(IPACM_LOG_DEBUG, "Matched client index: %d for vid %d\n", clnt_indx, data_wan->vlanID);
						get_client_memptr(eth_client, clnt_indx)->client_backhaul_prefix[0] = data_wan->ipv6_prefix[0];
						get_client_memptr(eth_client, clnt_indx)->client_backhaul_prefix[1] = data_wan->ipv6_prefix[1];
					}
				}
			}

			if(ip_type == IPA_IP_v6 || ip_type == IPA_IP_MAX)
			{
				if(handle_neigh_cache_ops(POST_NEIGH_CLIENT_IP_ADD_EVT, data_wan->ipv6_prefix, data_wan->vlanID) == IPACM_SUCCESS)
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "Posted Neighbor event from neigh cache with prefix 0x%08x:%08x\n",
					data_wan->ipv6_prefix[0],data_wan->ipv6_prefix[1]);
				}
			}
		}
		break;
		case IPA_HANDLE_MACSEC_ADD:
			IPACM_LOG(IPACM_LOG_DEBUG, "Received and will process an IPA_HANDLE_MACSEC_ADD\n");
			macsecMap = (ipa_macsec_map *)param;
			/*
			 * Check, whether the mapping change is addressed to this interface,
			 * and if yes, rename it to the macsec interface.
			 */
			if (virtualIface && strncmp(macsecMap->phy_name, physDevName, sizeof(physDevName)) == 0 ||
				strncmp(macsecMap->phy_name, dev_name, sizeof(dev_name)) == 0) {
				strlcpy(physDevName, macsecMap->phy_name, sizeof(physDevName));
				strlcpy(dev_name, macsecMap->macsec_name, sizeof(dev_name));
				virtualIface = true;
			}
			break;
		case IPA_HANDLE_MACSEC_DEL:
			IPACM_LOG(IPACM_LOG_DEBUG, "Received and will process an IPA_HANDLE_MACSEC_DEL\n");
			macsecMap = (ipa_macsec_map *)param;
			/*
			 * Check, whether the mapping change is addressed to this interface,
			 * and if yes, rename it to the eth interface.
			 */
			if (virtualIface && strncmp(macsecMap->macsec_name, dev_name, sizeof(dev_name)) == 0) {
				strlcpy(dev_name, physDevName, sizeof(dev_name));
				virtualIface = false;
				physDevName[0] = '\0';
			}
			break;

#ifdef IPA_L2TP_TUNNEL_UDP
	case IPA_HANDLE_WAN_L2TP_VLAN_DOWN:
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_HANDLE_WAN_L2TP_VLAN_DOWN event\n");
			ipacm_event_route_vlan *vlandown_data = (ipacm_event_route_vlan *)param;
			if(vlandown_data->VlanID)
			{
				set_vlan_mux_down(vlandown_data->VlanID);
			}
		}
		break;
#endif

	case IPA_QOS_RULE_ADD_EVENT:
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Received and will process an IPA_QOS_RULE_ADD_EVENT\n");
			for (int cnt = 0; cnt < num_eth_client; cnt++)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Install qos for clnt idx %d with vlan id %d\n", cnt, get_client_memptr(eth_client, cnt)->vlan_id);
				install_all_qos_route_rule(get_client_memptr(eth_client, cnt)->mac,
					get_client_memptr(eth_client, cnt)->vlan_id, NULL);
			}
			break;
		}

	case IPA_QOS_RULE_DEL_EVENT:
		{
			qos_delete_param_info *qos_param;
			qos_param = (qos_delete_param_info *)param;
			IPACM_LOG(IPACM_LOG_DEBUG, "Received and will process an IPA_QOS_RULE_DEL_EVENT\n");

			IPACM_LOG(IPACM_LOG_DEBUG, "Deleting %d qos eth clients \n", qos_param->client_cnt);

			for (int i = 0; i < qos_param->client_cnt; i++)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "QOS is v4 set %d for hdl %d\n",
						 qos_param->qos_client_list[i].route_rule_set_v4, qos_param->qos_client_list[i].qos_rt_rule_hdl_v4);

				if (qos_param->qos_client_list[i].route_rule_set_v4 &&
					(m_routing.DeleteRoutingHdl(qos_param->qos_client_list[i].qos_rt_rule_hdl_v4, IPA_IP_v4) == false))
				{
					return;
				}

				// Delete respective header processing contexts
				if (qos_param->qos_client_list[i].dscp_hpc_hdl_v4)
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "Deleting dscp v4 hpc 0x%x\n", qos_param->qos_client_list[i].dscp_hpc_hdl_v4);
					if (m_header.DeleteHeaderProcCtx(qos_param->qos_client_list[i].dscp_hpc_hdl_v4)
						== false)
					{
						IPACM_LOG(IPACM_LOG_ERR, "Failed to delete qos dscp hpc v4 hdl 0x%x\n",
						qos_param->qos_client_list[i].dscp_hpc_hdl_v4);
						return;
					}
				}

				IPACM_LOG(IPACM_LOG_DEBUG, "QOS is v6 set %d hdl %d\n",
					qos_param->qos_client_list[i].route_rule_set_v6,
					qos_param->qos_client_list[i].qos_rt_rule_hdl_v6);
				if (qos_param->qos_client_list[i].route_rule_set_v6 &&
					(m_routing.DeleteRoutingHdl(qos_param->qos_client_list[i].qos_rt_rule_hdl_v6, IPA_IP_v6) == false))
					return;

				if (qos_param->qos_client_list[i].dscp_hpc_hdl_v6)
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "Deleting dscp v6 hpc 0x%x\n", qos_param->qos_client_list[i].dscp_hpc_hdl_v6);
					if (m_header.DeleteHeaderProcCtx(qos_param->qos_client_list[i].dscp_hpc_hdl_v6)
						== false)
					{
						IPACM_LOG(IPACM_LOG_ERR, "Failed to delete qos dscp hpc v6 hdl 0x%x\n",
						qos_param->qos_client_list[i].dscp_hpc_hdl_v6);
						return;
					}
				}
			}

			break;
		}
	default:
		break;
	}

	return;
}
#ifdef FEATURE_L2TP
int IPACM_Lan::handle_l2tp_neigh(ipacm_event_data_all *data)
{
	if(IPACM_Iface::ipacmcfg->GetIPAVer() >= IPA_HW_None && IPACM_Iface::ipacmcfg->GetIPAVer() < IPA_HW_v4_0)
	{
		/* Add corresponding ipa_rm_resource_name of TX-endpoint up before IPV6 RT-rule set */
		IPACM_LOG(IPACM_LOG_DEBUG, "dev %s add producer dependency\n", dev_name);
		if(tx_prop != NULL)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "add rm dependency for L2TP interface.\n");
			IPACM_Iface::ipacmcfg->AddRmDepend(IPACM_Iface::ipacmcfg->ipa_client_rm_map_tbl[tx_prop->tx[0].dst_pipe], false);
		}
	}
	if((IPACM_Iface::ipacmcfg->ipacm_l2tp_enable == IPACM_L2TP_E2E)
#ifndef IPA_L2TP_TUNNEL_UDP
		&& data->iptype == IPA_IP_v4
#endif
		)
	{
		int index;
		l2tp_vlan_mapping_info info;
		index = get_eth_client_index(data->mac_addr);
		if(index != IPACM_INVALID_INDEX)
		{
			IPACM_LOG(IPACM_LOG_ERR, "eth client is found/attached already with index %d \n", index);
#ifndef IPA_L2TP_TUNNEL_UDP
			return IPACM_FAILURE;
#endif
		}
		else
		{
			index = num_eth_client;
			memset(get_client_memptr(eth_client, index), 0, eth_client_len);
		}
		if(IPACM_Iface::ipacmcfg->get_vlan_l2tp_mapping(data->iface_name, info) == IPACM_FAILURE)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Fail to get vlan-l2tp mapping.\n");
			return IPACM_FAILURE;
		}
		if((info.vlan_client_mac[0] == 0) && (info.vlan_client_mac[1] == 0) &&
			(info.vlan_client_mac[2] == 0) && (info.vlan_client_mac[3] == 0) &&
		 	(info.vlan_client_mac[4] == 0) && (info.vlan_client_mac[5] == 0))
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Query Getneigh for v4\n");
			ipa_nl_query_newneigh(AF_INET6, dev_name);
			IPACM_LOG(IPACM_LOG_DEBUG, "Query Getneigh for v6\n");
			ipa_nl_query_newneigh(AF_INET, dev_name);
			return IPACM_FAILURE;
		}
		if(num_eth_client >= IPA_MAX_NUM_ETH_CLIENTS)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Reached maximum number(%d) of eth clients\n", IPA_MAX_NUM_ETH_CLIENTS);
			return IPACM_FAILURE;
		}
		IPACM_LOG(IPACM_LOG_DEBUG, "client index: %d, ipv4_ul_first_pass_rules_set: %d, ipv4_header_set: %d, route_rule_set_v4: %d\n", index,
				get_client_memptr(eth_client, index)->ul_first_pass_rules_set, get_client_memptr(eth_client, index)->ipv4_header_set,
				get_client_memptr(eth_client, index)->route_rule_set_v4);
		IPACM_LOG(IPACM_LOG_DEBUG, "client index: %d, ipv6_ul_first_pass_rules_set: %d, ipv6_header_set: %d, route_rule_set_v6: %d\n", index,
				get_client_memptr(eth_client, index)->ul_first_pass_rules_set, get_client_memptr(eth_client, index)->ipv6_header_set,
				get_client_memptr(eth_client, index)->route_rule_set_v6);

#ifdef IPA_L2TP_TUNNEL_UDP
		if(install_l2tp_udp_dl_rules(data, index, data->iptype) != IPACM_SUCCESS)
		{
			/* Added nat supported list for ipv6
			to add the prefix to CT supported list
			to up the wan PDN and updated the wan prefix in client structure*/
			if(data->iptype == IPA_IP_v6)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Adding client v6 prefix to CT supported list.\n");
				HandleNeighIpAddrAddEvt(data);
			}
			IPACM_LOG(IPACM_LOG_ERR, "Failed to add l2tp dl rules.\n");
			return IPACM_FAILURE;
		}

		/* Add NAT rules after ipv4 RT rules are set */
		HandleNeighIpAddrAddEvt(data);

		if(install_l2tp_udp_ul_rules(data, index) != IPACM_SUCCESS)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Failed to add l2tp ul rules.\n");
			return IPACM_FAILURE;
		}
#else
		/* Add NAT rules after ipv4 RT rules are set */
		CtList->HandleNeighIpAddrAddEvt(data);
		index = num_eth_client;
		if(install_l2tp_dl_rules(data, index) != IPACM_SUCCESS)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Failed to add l2tp dl rules.\n");
			return IPACM_FAILURE;
		}

		if(install_l2tp_ul_rules(data, index) != IPACM_SUCCESS)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Failed to add l2tp ul rules.\n");
			/* delete dl rules */
			m_routing.DeleteRoutingHdl(get_client_memptr(eth_client, index)->dl_first_pass_rt_rule_hdl, IPA_IP_v4);
			m_routing.DeleteRoutingHdl(get_client_memptr(eth_client, index)->dl_second_pass_rt_rule_hdl, IPA_IP_v6);
			m_header.DeleteHeaderProcCtx(get_client_memptr(eth_client, index)->dl_first_pass_hdr_proc_ctx_hdl[IPA_IP_v4]);
			m_header.DeleteHeaderHdl(get_client_memptr(eth_client, index)->dl_first_pass_hdr_hdl[IPA_IP_v4]);
			m_header.DeleteHeaderHdl(get_client_memptr(eth_client, index)->dl_second_pass_hdr_hdl);
			return IPACM_FAILURE;
		}
		num_eth_client++;
#endif
	}
#ifdef FEATURE_L2TP
	if(IPACM_Iface::ipacmcfg->ipacm_l2tp_enable == IPACM_L2TP)
	{
		eth_bridge_post_event(IPA_ETH_BRIDGE_CLIENT_ADD,
			IPA_IP_MAX, data->mac_addr, NULL, data->iface_name);
	}
#endif
	return 0;
}
#endif


#ifdef FEATURE_SOCKSv5
/* add socksv5 flt rule. */
int IPACM_Lan::add_socksv5_flt_rule(ipa_socksv5_msg *data_event_conn)
{
	int i, k, len = -1;
	int fd_ipa = 0;
	struct ipa_flt_rule_add flt_rule_entry = {0};
	struct ipa_flt_rule_add flt_rule_entry_socks = {0};
	struct ipa_flt_rule_add flt_rule_entry_r = {0};
	struct ipa_ioc_add_flt_rule_after *pFilteringTable = NULL;
	int ret = IPACM_SUCCESS;
	ipacm_ext_prop* ext_prop = NULL;

	if (rx_prop == NULL || tx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "No rx or tx properties registered for iface %s\n", dev_name);
		return IPACM_FAILURE;
	}
	if(num_socksv5_flt >= (IPA_MAX_SOCKS_FLT_RULE - 1))
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate ipa_ioc_add_flt_rule_after memory...\n");
		return IPACM_FAILURE;
	}

	if (!socksv5_set)
	{
		len = sizeof(struct ipa_ioc_add_flt_rule_after) + sizeof(struct ipa_flt_rule_add);
		pFilteringTable = (struct ipa_ioc_add_flt_rule_after*)malloc(len);
		if (NULL == pFilteringTable)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate ipa_ioc_add_flt_rule_after memory...\n");
			return IPACM_FAILURE;
		}
		memset(pFilteringTable, 0, len);

		pFilteringTable->commit = 1;
		pFilteringTable->ep = rx_prop->rx[0].src_pipe;
		pFilteringTable->ip = IPA_IP_v6;
		pFilteringTable->num_rules = 1;
		/* since socksv5 is tcp, should be compatible to l2tp over udp*/

		pFilteringTable->add_after_hdl = eth_bridge_flt_rule_offset[0][IPA_IP_v6];

		fd_ipa = open(IPA_DEVICE_NAME, O_RDWR);
		if(fd_ipa == 0)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Failed to open %s\n",IPA_DEVICE_NAME);
			ret = IPACM_FAILURE;
			goto end;
		}

		memset(&flt_rule_entry, 0, sizeof(flt_rule_entry));
		flt_rule_entry.at_rear = 1;
		flt_rule_entry.rule.action = IPA_PASS_TO_SRC_NAT;
		flt_rule_entry.rule.hashable = true;
		memcpy(&flt_rule_entry.rule.attrib, &rx_prop->rx[0].attrib, sizeof(flt_rule_entry.rule.attrib));

		/* Match src/dst ipv6 */
		flt_rule_entry.rule.attrib.attrib_mask |= IPA_FLT_DST_ADDR;
		flt_rule_entry.rule.attrib.u.v6.dst_addr[0] = data_event_conn->ul_in.ipv6_dst[0];
		flt_rule_entry.rule.attrib.u.v6.dst_addr[1] = data_event_conn->ul_in.ipv6_dst[1];
		flt_rule_entry.rule.attrib.u.v6.dst_addr[2] = data_event_conn->ul_in.ipv6_dst[2];
		flt_rule_entry.rule.attrib.u.v6.dst_addr[3] = data_event_conn->ul_in.ipv6_dst[3];
		flt_rule_entry.rule.attrib.u.v6.dst_addr_mask[0] = 0xFFFFFFFF;
		flt_rule_entry.rule.attrib.u.v6.dst_addr_mask[1] = 0xFFFFFFFF;
		flt_rule_entry.rule.attrib.u.v6.dst_addr_mask[2] = 0xFFFFFFFF;
		flt_rule_entry.rule.attrib.u.v6.dst_addr_mask[3] = 0xFFFFFFFF;

		flt_rule_entry.rule.attrib.attrib_mask |= IPA_FLT_NEXT_HDR;
		flt_rule_entry.rule.attrib.u.v6.next_hdr = (uint8_t)IPACM_FIREWALL_IPPROTO_TCP;

		/* get rt_tbl_v6 handle */
		if (false == m_routing.GetRoutingTable(&IPACM_Iface::ipacmcfg->rt_tbl_v6))
		{
			IPACM_LOG(IPACM_LOG_ERR, "m_routing.GetRoutingTable(&IPACM_Iface::ipacmcfg->rt_tbl_v6=0x%p) Failed.\n", &IPACM_Iface::ipacmcfg->rt_tbl_v6);
			ret = IPACM_FAILURE;
			goto end;
		}
		flt_rule_entry.rule.rt_tbl_hdl = IPACM_Iface::ipacmcfg->rt_tbl_v6.hdl;
		IPACM_LOG(IPACM_LOG_DEBUG, "rt_tbl_v6.hdl %d\n", flt_rule_entry.rule.rt_tbl_hdl);

		memcpy(&(pFilteringTable->rules[0]), &flt_rule_entry, sizeof(flt_rule_entry));
		if(m_filtering.AddFilteringRuleAfter(pFilteringTable) == false)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Failed to add client filtering rules.\n");
			ret = IPACM_FAILURE;
			goto end;
		}
		socksv5_flt_hdl_v6[num_socksv5_flt++] = pFilteringTable->rules[0].flt_rule_hdl;

		free(pFilteringTable);
		pFilteringTable = NULL;
		socksv5_set = true;
	}

	/* In V6-V6 UL case add a rule for second pass with action as RT */
	if(data_event_conn->dl_in.ip_type == IPA_IP_v6)
	{
		for (i=0; i < IPACM_Iface::ipacmcfg->socksv5_v6_pdn; i++)
		{
			if (IPACM_Iface::ipacmcfg->pdn_ipv6_in_use[i] &&
				IPACM_Iface::ipacmcfg->pdn_ipv6[i][0] == data_event_conn->dl_in.ipv6_dst[0] &&
				IPACM_Iface::ipacmcfg->pdn_ipv6[i][1] == data_event_conn->dl_in.ipv6_dst[1])
			{
				IPACM_Iface::ipacmcfg->pdn_ipv6_wan_up[i] = 1;
				len = sizeof(struct ipa_ioc_add_flt_rule_after) + IPA_MAX_SOCKS_FLT_RULE * sizeof(struct ipa_flt_rule_add);
				pFilteringTable = (struct ipa_ioc_add_flt_rule_after*)malloc(len);
				if (NULL == pFilteringTable)
				{
					IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate memory to pFilteringTable...\n");
					return IPACM_FAILURE;
				}

				memset(pFilteringTable, 0, len);

				/* ext_prop will have a Q6 UL rules*/
				ext_prop = IPACM_Iface::ipacmcfg->GetExtProp(IPA_IP_v6);

				if(ext_prop == NULL || ext_prop->num_ext_props <= 0)
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "No extended properties found not configuring UL Second pass rules for SocksV5\n");
					ret = IPACM_SUCCESS;
					goto end;
				}

				if (ext_prop->num_ext_props > MAX_WAN_UL_FILTER_RULES)
				{
					IPACM_LOG(IPACM_LOG_ERR, "number of modem UL rules > MAX_WAN_UL_FILTER_RULES, aborting...\n");
					ret = IPACM_FAILURE;
					goto end;
				}

				k = 0;
				for (i = 0; i < ext_prop->num_ext_props; i++)
				{
					if(k >= IPA_MAX_SOCKS_FLT_RULE)
					{
						IPACM_LOG(IPACM_LOG_ERR, "MAX rules[%d] has been updated. Dropping rules[%d ... %d]\n",
							IPA_MAX_SOCKS_FLT_RULE, k, MAX_WAN_UL_FILTER_RULES);
						break;
					}
					if (ext_prop->prop[i].replicate_needed != true)
						continue;

					memset(&flt_rule_entry, 0, sizeof(flt_rule_entry));
					flt_rule_entry.at_rear = true;
					flt_rule_entry.flt_rule_hdl = -1;
					flt_rule_entry.status = -1;
					flt_rule_entry.rule.eq_attrib_type = 1;
					flt_rule_entry.rule.action = IPA_PASS_TO_ROUTING;

					memcpy(&flt_rule_entry.rule.eq_attrib,
							&ext_prop->prop[i].eq_attrib,
							sizeof(ext_prop->prop[i].eq_attrib));
					flt_rule_entry.rule.rt_tbl_idx = ext_prop->prop[i].rt_tbl_idx;
					flt_rule_entry.rule.hashable = ext_prop->prop[i].is_rule_hashable;
					flt_rule_entry.rule.rule_id = ext_prop->prop[i].rule_id;

					if(rx_prop->rx[0].attrib.attrib_mask & IPA_FLT_META_DATA) //turn on meta-data equation
					{
						   flt_rule_entry.rule.eq_attrib.rule_eq_bitmap |= (1<<9);
						   flt_rule_entry.rule.eq_attrib.metadata_meq32_present = 1;
						   flt_rule_entry.rule.eq_attrib.metadata_meq32.offset = 0;
						   flt_rule_entry.rule.eq_attrib.metadata_meq32.value |= rx_prop->rx[0].attrib.meta_data;
						   flt_rule_entry.rule.eq_attrib.metadata_meq32.mask |= rx_prop->rx[0].attrib.meta_data_mask;
					}

					memset(&flt_rule_entry_socks, 0, sizeof(struct ipa_flt_rule_add));
					flt_rule_entry_socks.at_rear = true;
					flt_rule_entry_socks.flt_rule_hdl = -1;
					flt_rule_entry_socks.status = -1;
					flt_rule_entry_socks.rule.eq_attrib_type = 1;
					flt_rule_entry.rule.rt_tbl_idx = ext_prop->prop[i].rt_tbl_idx;

					flt_rule_entry_socks.rule.attrib.attrib_mask |= rx_prop->rx[0].attrib.attrib_mask;
					flt_rule_entry_socks.rule.attrib.attrib_mask &= ~IPA_FLT_META_DATA;
					flt_rule_entry_socks.rule.attrib.meta_data_mask = rx_prop->rx[0].attrib.meta_data_mask;
					flt_rule_entry_socks.rule.attrib.meta_data = rx_prop->rx[0].attrib.meta_data;

					/* Match src ipv6 */
					flt_rule_entry_socks.rule.attrib.attrib_mask |= IPA_FLT_SRC_ADDR;
					flt_rule_entry_socks.rule.attrib.u.v6.src_addr[0] = data_event_conn->dl_in.ipv6_dst[3];
					flt_rule_entry_socks.rule.attrib.u.v6.src_addr[1] = data_event_conn->dl_in.ipv6_dst[2];
					flt_rule_entry_socks.rule.attrib.u.v6.src_addr[2] = data_event_conn->dl_in.ipv6_dst[1];
					flt_rule_entry_socks.rule.attrib.u.v6.src_addr[3] = data_event_conn->dl_in.ipv6_dst[0];
					flt_rule_entry_socks.rule.attrib.u.v6.src_addr_mask[0] = 0xFFFFFFFF;
					flt_rule_entry_socks.rule.attrib.u.v6.src_addr_mask[1] = 0xFFFFFFFF;
					flt_rule_entry_socks.rule.attrib.u.v6.src_addr_mask[2] = 0xFFFFFFFF;
					flt_rule_entry_socks.rule.attrib.u.v6.src_addr_mask[3] = 0xFFFFFFFF;

					/* Match Next header to TCP */
					flt_rule_entry_socks.rule.attrib.attrib_mask |= IPA_FLT_NEXT_HDR;
					flt_rule_entry_socks.rule.attrib.u.v6.next_hdr = (uint8_t)IPACM_FIREWALL_IPPROTO_TCP;

					/* Actual replication of modem rule happens here*/
					if (replicate_flt_rule(&flt_rule_entry_r, &flt_rule_entry, &flt_rule_entry_socks) == false)
					{
						IPACM_LOG(IPACM_LOG_ERR, "Replication Failed!\n");
						continue;
					}
					flt_rule_entry_r.rule.action = IPA_PASS_TO_ROUTING;
					memcpy(&(pFilteringTable->rules[k++]), &flt_rule_entry_r, sizeof(flt_rule_entry));

				}

				pFilteringTable->commit = 1;
				pFilteringTable->ep = rx_prop->rx[0].src_pipe;
				pFilteringTable->ip = IPA_IP_v6;
				pFilteringTable->num_rules = k;
				pFilteringTable->add_after_hdl = eth_bridge_flt_rule_offset[0][IPA_IP_v6];

				if((num_socksv5_flt + pFilteringTable->num_rules) > (IPA_MAX_SOCKS_FLT_RULE - 1))
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "Failed to add rules. Max Socks rules already installed\n");
					ret = IPACM_FAILURE;
					goto end;
				}

				if(m_filtering.AddFilteringRuleAfter(pFilteringTable) == false)
				{
					IPACM_LOG(IPACM_LOG_ERR, "Failed to add client filtering rules.\n");
					ret = IPACM_FAILURE;
					goto end;
				}

				for (i = 0; i < pFilteringTable->num_rules; i++)
				{
					socksv5_flt_hdl_v6[num_socksv5_flt++] = pFilteringTable->rules[i].flt_rule_hdl;
				}
			}
		}
	}

end:
	if (pFilteringTable)
		free(pFilteringTable);
	if (fd_ipa)
		close(fd_ipa);
	return ret;
}

/* del socksv5 flt rule */
int IPACM_Lan::del_socksv5_flt_rule(void)
{
	int i;
	for(i = 0; i < num_socksv5_flt; i++)
	{
		if(socksv5_flt_hdl_v6[i] != 0)
		{
			if(m_filtering.DeleteFilteringHdls(&socksv5_flt_hdl_v6[i], IPA_IP_v6, 1) == false)
			{
				num_socksv5_flt = num_socksv5_flt - i;
				return IPACM_FAILURE;
			}
			socksv5_flt_hdl_v6[i] = 0;
		}
	}
	num_socksv5_flt = num_socksv5_flt - i;
	memset(IPACM_Iface::ipacmcfg->pdn_ipv6_wan_up, 0, IPA_MAX_NUM_HW_PDNS*sizeof(int));
	socksv5_set = false;
	return IPACM_SUCCESS;
}
#endif

/*
handle_neigh_cache_ops:
Function to perform neigh cache operations

Parameters:
ops:
Operation type in ipacm_neigh_cache_ops_type enum
vlan_id:
If operation needed for particular vlan

ops                             data
NEIGH_CLIENT_ADD                ipacm_event_data_all *data
NEIGH_CLIENT_DEL                uint32_t *ipv6_addr
NEIGH_CLIENT_DEL_PREFIX         uint32_t *ipv6_addr
POST_NEIGH_CLIENT_IP_ADDR_EVT   uint32_t *ipv6_addr
*/
int IPACM_Lan::handle_neigh_cache_ops(ipacm_neigh_cache_ops_type ops, void *data, uint16_t vlan_id)
{
	ipacm_event_data_all data_all;
	ipacm_event_data_all * data_new = NULL;
	uint32_t *ipv6_addr = NULL;
	std::list <ipacm_event_data_all>::iterator it;
	ipacm_cmd_q_data evt_data;
	int ret = IPACM_SUCCESS;

	switch (ops)
	{
	case NEIGH_CLIENT_ADD:
		{
			if(data == NULL)
			{
				IPACM_LOG(IPACM_LOG_ERR, "Wrong param: data is not proper\n");
				ret = IPACM_FAILURE;
				goto end;
			}
			data_new = (ipacm_event_data_all *)data;
			if (neigh_cache.size() < 2*IFACE_MAX*IPA_MAX_NUM_HW_PATH_CLIENTS)
			{
				for (it = neigh_cache.begin(); it != neigh_cache.end(); ++it)
				{
					if ((it->ipv6_addr[0] == data_new->ipv6_addr[0]) && (it->ipv6_addr[1] == data_new->ipv6_addr[1])
						&& (it->ipv6_addr[2] == data_new->ipv6_addr[2])  && (it->ipv6_addr[3] == data_new->ipv6_addr[3]))
					{
						IPACM_LOG(IPACM_LOG_DEBUG, "Already cached client v6 addr : 0x%08x:%08x:%08x:%08x mac 0x%x%x%x%x%x%x\n",
							data_new->ipv6_addr[0], data_new->ipv6_addr[1], data_new->ipv6_addr[2], data_new->ipv6_addr[3],
							data_new->mac_addr[0], data_new->mac_addr[1], data_new->mac_addr[2], data_new->mac_addr[3], data_new->mac_addr[4], data_new->mac_addr[5]);
						break;
					}
				}
				if (it == neigh_cache.end())
				{
					memcpy(&data_all, data_new, sizeof(ipacm_event_data_all));
					neigh_cache.push_back(data_all);
					IPACM_LOG(IPACM_LOG_DEBUG, "Caching v6 addr : 0x%08x:%08x:%08x:%08x mac 0x%x%x%x%x%x%x\n",
						data_all.ipv6_addr[0], data_all.ipv6_addr[1], data_all.ipv6_addr[2], data_all.ipv6_addr[3],
						data_all.mac_addr[0], data_all.mac_addr[1], data_all.mac_addr[2], data_all.mac_addr[3], data_all.mac_addr[4], data_all.mac_addr[5]);
				}
			}
			else
			{
				IPACM_LOG(IPACM_LOG_ERR, "Already max num of elements in the cache\n");
				ret = IPACM_FAILURE;
				goto end;
			}
		}
		break;

	case NEIGH_CLIENT_DEL:
		{
			if(data == NULL)
			{
				IPACM_LOG(IPACM_LOG_ERR, "Wrong param: v6 address not proper\n");
				ret = IPACM_FAILURE;
				goto end;
			}
			ipv6_addr = (uint32_t *)data;
			if(ipv6_addr[0] == 0 && ipv6_addr[1] == 0 &&
				ipv6_addr[2] == 0 && ipv6_addr[3] == 0)
			{
				IPACM_LOG(IPACM_LOG_ERR, "Wrong param: Invalid v6 address\n");
				ret = IPACM_FAILURE;
				goto end;
			}
			for (it = neigh_cache.begin(); it != neigh_cache.end(); ++it)
			{
				if ((it->ipv6_addr[0] == ipv6_addr[0]) && (it->ipv6_addr[1] == ipv6_addr[1])
					&& (it->ipv6_addr[2] == ipv6_addr[2]) && (it->ipv6_addr[3] == ipv6_addr[3]))
				{
					if(vlan_id == 0 ||(vlan_id > 0 && it->vlanID == vlan_id))
					{
						neigh_cache.erase(it);
						IPACM_LOG(IPACM_LOG_DEBUG, "deleted v6 addr : 0x%08x:%08x:%08x:%08x from cache\n",
							ipv6_addr[0], ipv6_addr[1], ipv6_addr[2], ipv6_addr[3]);
						break;
					}
				}
			}
		}
		break;

	case NEIGH_CLIENT_DEL_PREFIX:
		{
			if(data == NULL)
			{
				IPACM_LOG(IPACM_LOG_ERR, "Wrong param: v6 address not proper\n");
				ret = IPACM_FAILURE;
				goto end;
			}
			ipv6_addr = (uint32_t *)data;
			if(ipv6_addr[0] == 0 && ipv6_addr[1] == 0)
			{
				IPACM_LOG(IPACM_LOG_ERR, "Wrong param: Invalid v6 address\n");
				ret = IPACM_FAILURE;
				goto end;
			}
			it = neigh_cache.begin();
			while (it != neigh_cache.end())
			{
				if (it->ipv6_addr[0] == ipv6_addr[0] && it->ipv6_addr[1] == ipv6_addr[1])
				{
					if(vlan_id == 0 ||(vlan_id > 0 && it->vlanID == vlan_id))
					{
						it = neigh_cache.erase(it);
						IPACM_LOG(IPACM_LOG_DEBUG, "deleted v6 addr : 0x%08x:%08x:%08x:%08x from cache\n",
								ipv6_addr[0], ipv6_addr[1], ipv6_addr[2], ipv6_addr[3]);
					}
					else
					{
						it++;
					}
				}
				else
				{
					it++;
				}
			}
		}
		break;

	case POST_NEIGH_CLIENT_IP_ADD_EVT:
		{
			if(data == NULL)
			{
				IPACM_LOG(IPACM_LOG_ERR, "Wrong param: v6 address not proper\n");
				ret = IPACM_FAILURE;
				goto end;
			}
			ipv6_addr = (uint32_t *)data;
			if(ipv6_addr[0] == 0 && ipv6_addr[1] == 0)
			{
				IPACM_LOG(IPACM_LOG_ERR, "Wrong param: Invalid v6 address\n");
				ret = IPACM_FAILURE;
				goto end;
			}
			it = neigh_cache.begin();
			while (it != neigh_cache.end())
			{
				if (it->ipv6_addr[0] == ipv6_addr[0] && it->ipv6_addr[1] == ipv6_addr[1])
				{
					if(vlan_id == 0 ||(vlan_id > 0 && it->vlanID == vlan_id))
					{
						evt_data.event = IPA_NEIGH_CLIENT_IP_ADDR_ADD_EVENT;
						data_new = (ipacm_event_data_all *)malloc(sizeof(ipacm_event_data_all));
						if (data_new == NULL)
						{
							IPACM_LOG(IPACM_LOG_ERR, "Unable to allocate memory\n");
							break;
						}
						memset(data_new, 0, sizeof(ipacm_event_data_all));
						data_new->iptype = IPA_IP_v6;
						data_new->if_index = it->if_index;
						memcpy(data_new->ipv6_addr,it->ipv6_addr, 4*sizeof(uint32_t));
						memcpy(data_new->mac_addr, it->mac_addr, IPA_MAC_ADDR_SIZE);
						memcpy(data_new->iface_name, it->iface_name, IPA_IFACE_NAME_LEN);
						evt_data.evt_data = (void *)data_new;
						IPACM_EvtDispatcher::PostEvt(&evt_data);
						IPACM_LOG(IPACM_LOG_DEBUG, "Posted event %d, with %s for ipv6 client\n",
							evt_data.event, data_new->iface_name);
						IPACM_LOG(IPACM_LOG_DEBUG, "v6 addr : 0x%08x:%08x:%08x:%08x mac : 0x%x%x%x%x%x%x\n",
							it->ipv6_addr[0], it->ipv6_addr[1], it->ipv6_addr[2], it->ipv6_addr[3],
							it->mac_addr[0], it->mac_addr[1], it->mac_addr[2], it->mac_addr[3], it->mac_addr[4], it->mac_addr[5]);
						it = neigh_cache.erase(it);
					}
					else
					{
						it++;
					}
				}
				else
				{
					it++;
				}
			}
		}
		break;

	default:
		break;
	}
end:
	return ret;
}

int IPACM_Lan::del_ul_flt_rules(enum ipa_ip_type iptype)
{
	int idx = 0;
	int j = 0;
	IPACM_LOG(IPACM_LOG_DEBUG, "Deleting modem UL flt rules for iptype(%d)\n", iptype);

	if (rx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Rx prop is NULL, return\n");
		return IPACM_SUCCESS;
	}

	for (j = 0; j < rx_prop->num_rx_props / 2 && j < IPA_MAX_NUM_PROPS; j++)
	{
		idx = j * 2;
		IPACM_LOG(IPACM_LOG_DEBUG, "Delete rules at idx %d\n", idx);

		if(iptype == IPA_IP_v4)
		{
			if (num_wan_ul_fl_rule_v4[j] == 0)
			{
				IPACM_LOG(IPACM_LOG_ERR, "No modem UL rules were installed, return...\n");
				modem_ul_v4_set[j] = false;
				return IPACM_SUCCESS;
			}
#ifdef FEATURE_IPACM_PER_CLIENT_STATS
			if(IPACM_Iface::ipacmcfg->ipacm_lan_stats_enable == false)
#endif
			{
				if(num_wan_ul_fl_rule_v4[j] > MAX_WAN_UL_FILTER_RULES)
				{
					IPACM_LOG(IPACM_LOG_ERR, "number of wan_ul_fl_rule_v4 (%d) > MAX_WAN_UL_FILTER_RULES (%d), aborting...\n", num_wan_ul_fl_rule_v4[j], MAX_WAN_UL_FILTER_RULES);
					return IPACM_FAILURE;
				}
				
				if(m_filtering.DeleteFilteringHdls(wan_ul_fl_rule_hdl_v4[j],
					IPA_IP_v4, num_wan_ul_fl_rule_v4[j]) == false)
				{
					IPACM_LOG(IPACM_LOG_ERR, "Error Deleting RuleTable(1) to Filtering, aborting...\n");
					return IPACM_FAILURE;
				}
				IPACM_Iface::ipacmcfg->decreaseFltRuleCount(rx_prop->rx[0].src_pipe, IPA_IP_v4, num_wan_ul_fl_rule_v4[j]);

				memset(wan_ul_fl_rule_hdl_v4[j], 0, MAX_WAN_UL_FILTER_RULES * sizeof(uint32_t));
				memset(xlat_ctx.ul_rule_id_hdl_map[j], 0, MAX_WAN_UL_FILTER_RULES * sizeof(rule_id_hdl_map));
				num_wan_ul_fl_rule_v4[j] = 0;
			}
#ifdef FEATURE_IPACM_PER_CLIENT_STATS
			else {
				IPACM_LOG(IPACM_LOG_DEBUG, "deleting uplink filter rule\n");
				if(delete_uplink_filter_rule(IPA_IP_v4) == IPACM_FAILURE)
				{
					IPACM_LOG(IPACM_LOG_ERR, "Error delete_uplink_filter_rule, aborting...\n");
					return IPACM_FAILURE;
				}
				num_wan_ul_fl_rule_v4[j] = 0;
			}
#endif
		modem_ul_v4_set[j] = false;
		}
		else
		{
#ifdef FEATURE_IPV6_NAT
			if(IPACM_Iface::ipacmcfg->ipv6_nat_enable)
				delete_ipv6_nat_ula_prefix_flt_rule();
#endif
			if(num_wan_ul_fl_rule_v6[j] == 0)
			{
				IPACM_LOG(IPACM_LOG_ERR, "No modem UL rules were installed, return...\n");
				modem_ul_v6_set[j] = false;
				return IPACM_SUCCESS;
			}
#ifdef FEATURE_IPACM_PER_CLIENT_STATS
			if(IPACM_Iface::ipacmcfg->ipacm_lan_stats_enable == false)
#endif
			{
#ifndef IPA_V6_UL_WL_FIREWALL_HANDLE
				if(num_wan_ul_fl_rule_v6[j] > MAX_WAN_UL_FILTER_RULES)
#else
				if(num_wan_ul_fl_rule_v6[j] > IPACM_MAX_V6_UL_WL_FIREWALL_ENTRIES)
#endif
				{
					IPACM_LOG(IPACM_LOG_ERR, " the number of rules (%d) are bigger than array (%d), aborting...\n", num_wan_ul_fl_rule_v6[j], MAX_WAN_UL_FILTER_RULES);
					return IPACM_FAILURE;
				}

				if(m_filtering.DeleteFilteringHdls(wan_ul_fl_rule_hdl_v6[j],
					IPA_IP_v6, num_wan_ul_fl_rule_v6[j]) == false)
				{
					IPACM_LOG(IPACM_LOG_ERR, "Error Deleting RuleTable(1) to Filtering, aborting...\n");
					return IPACM_FAILURE;
				}
				IPACM_Iface::ipacmcfg->decreaseFltRuleCount(rx_prop->rx[0].src_pipe, IPA_IP_v6, num_wan_ul_fl_rule_v6[j]);
#ifndef IPA_V6_UL_WL_FIREWALL_HANDLE
				memset(wan_ul_fl_rule_hdl_v6[j], 0, MAX_WAN_UL_FILTER_RULES * sizeof(uint32_t));
#else
				memset(wan_ul_fl_rule_hdl_v6[j], 0, IPACM_MAX_V6_UL_WL_FIREWALL_ENTRIES * sizeof(uint32_t));
#endif
				num_wan_ul_fl_rule_v6[j] = 0;
			}
#ifdef FEATURE_IPACM_PER_CLIENT_STATS
			else {
				IPACM_LOG(IPACM_LOG_DEBUG, "deleting uplink filter rule v6\n");
				if(delete_uplink_filter_rule(IPA_IP_v6) == IPACM_FAILURE)
				{
					IPACM_LOG(IPACM_LOG_ERR, "Error delete_uplink_filter_rule, aborting...\n");
					return IPACM_FAILURE;
				}
				num_wan_ul_fl_rule_v6[j] = 0;
			}
#endif
			modem_ul_v6_set[j] = false;
		}
		IPACM_LOG(IPACM_LOG_DEBUG, "modem_ul_v6_set:%d, modem_ul_v4_set :%d\n", modem_ul_v6_set[j], modem_ul_v4_set[j]);
	}
	return IPACM_SUCCESS;
}

#ifdef FEATURE_VLAN_MPDN
int IPACM_Lan::handle_vlan_neighbor(ipacm_event_data_all *data)
{
	uint16_t vlan_id = 0;
	uint8_t priority = 0;
	ipacm_event_data_all data_all;
	std::list <ipacm_event_data_all>::iterator it;
	int eth_index = 0;
#ifdef FEATURE_IPACM_PER_CLIENT_STATS
	int retval;
#endif
	int skip_nat_set = 0;
	ipacm_bridge *bridge;
	bool is_ula_ipv6_addr = 0;

	memset(&data_all, 0, sizeof(ipacm_event_data_all));
#ifdef IPA_VLAN_PRIORITY
	if (IPACM_Iface::ipacmcfg->get_vlan_id(data->iface_name, &vlan_id, &priority))
#else
	if (IPACM_Iface::ipacmcfg->get_vlan_id(data->iface_name, &vlan_id))
#endif
	{
		if(!IPACM_Iface::ipacmcfg->is_added_vlan_iface(data->iface_name)
#ifdef IPA_L2TP_TUNNEL_UDP
			|| ! IPACM_Iface::ipacmcfg->check_l2tp_iface(data->iface_name)
#endif
			)
		{
			IPACM_LOG(IPACM_LOG_INFO, "ignoring neighbor of not added IF %s \n", data->iface_name);
			return 0;
		}
		IPACM_LOG(IPACM_LOG_ERR, "failed getting vlan ID of iface %s \n", data->iface_name);
		return IPACM_FAILURE;
	}
#ifdef IPA_VLAN_PRIORITY
	IPACM_LOG(IPACM_LOG_DEBUG, "VLAN IF %s got client, vlan id %d priority %d\n", data->iface_name, vlan_id, priority);
#else
	IPACM_LOG(IPACM_LOG_DEBUG, "VLAN IF %s got client, vlan id %d \n", data->iface_name, vlan_id);
#endif
	data->vlanID = vlan_id;

	bridge = IPACM_Iface::ipacmcfg->get_vlan_bridge_from_vid(vlan_id);
	if(!bridge && data->iptype == IPA_IP_v4)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "non bridged VLAN interface for v4 %s, ignoring\n", data->iface_name);
		return IPACM_FAILURE;
	}
	if(data->iptype == IPA_IP_v6 || data->iptype == IPA_IP_MAX)
	{
		is_ula_ipv6_addr = IPACM_Iface::ipacmcfg->is_unique_local_ipv6_addr(data->ipv6_addr);
	}

	if(IPACM_Iface::ipacmcfg->ipacm_mpdn_enable) {
		if(data->iptype == IPA_IP_v6)
		{
			if(IPACM_Wan::is_global_ipv6_addr(data->ipv6_addr))
			{
				if (!IPACM_Wan::isWan_active_with_prefix(data->ipv6_addr) &&
					!(IPACM_Iface::ipacmcfg->ipv6_nat_enable && is_ula_ipv6_addr))
				{
					if(handle_neigh_cache_ops(NEIGH_CLIENT_ADD, data) != IPACM_SUCCESS)
					{
						IPACM_LOG(IPACM_LOG_DEBUG, "Failed to add data in neigh cache\n");
					}
					return IPACM_FAILURE;
				}

				/* add ipv6 prefix */
				IPACM_Iface::ipacmcfg->add_vlan_ipv6_prefix(data->ipv6_addr, ipa_if_num, vlan_id);
			}
		}
		else if(data->iptype == IPA_IP_v4)
		{
			/* This is to avoid installing IPA private subnet Filter rules in case of
			 * IPPT without NAT scenario to avoid packets taking SW path because we
			 * are installing private subnet rules with public IP assigned to bridge
			 * since bridge has no longer the private IP assigned. */
			for (int i = 0; i < MAX_NUM_IP_PASS_MPDN; i++)
			{
				if(IPACM_Iface::ipacmcfg->ip_pass_mpdn_table[i].valid_entry == true &&
						IPACM_Iface::ipacmcfg->ip_pass_mpdn_table[i].ip_pass_skip_nat == 1)
				{
					skip_nat_set = 1;
					break;
				}
			}
			if(!skip_nat_set)
			{
				add_vlan_private_subnet(bridge);
			}
		}
#ifdef IPA_L2TP_TUNNEL_UDP
		if(!IPACM_Iface::ipacmcfg->check_l2tp_iface(data->iface_name))
		{
			skip_nat_set = 0;
			/* first construct ETH full header */
			if(IPACM_Iface::ipacmcfg->is_dummy_VID(vlan_id))
			{
				handle_eth_hdr_init(data->mac_addr);
			}
			else
			{
				handle_eth_hdr_init(data->mac_addr, bridge, vlan_id, true, priority, is_ula_ipv6_addr);
			}
		}
#else
		skip_nat_set = 0;
		/* first construct ETH full header */
		if(IPACM_Iface::ipacmcfg->is_dummy_VID(vlan_id))
		{
			handle_eth_hdr_init(data->mac_addr);
		}
		else
		{
			handle_eth_hdr_init(data->mac_addr, bridge, vlan_id, true, priority, is_ula_ipv6_addr);
		}
#endif
	}
	else
	{
		/* first construct ETH full header */
		handle_eth_hdr_init(data->mac_addr, NULL, vlan_id, true, priority, is_ula_ipv6_addr);
	}

	eth_index = get_eth_client_index(data->mac_addr, vlan_id);

#ifdef IPA_L2TP_TUNNEL_UDP
	if(!IPACM_Iface::ipacmcfg->check_l2tp_iface(data->iface_name))
	{
		/* If the interface is of type L2TP then get_eth_client_index
		 * return INVALID is expected, For other vlan interface it is
		 * not expected so at that time need to return IPACM failure
		 */
		if (eth_index == IPACM_INVALID_INDEX)
		{
			IPACM_LOG(IPACM_LOG_ERR, "eth client not found/attached \n");
			return IPACM_FAILURE;
		}

		if(data->iptype == IPA_IP_v4)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "construct ETH header and route rules \n");
			/* Associate with IP and construct RT-rule */
			if(handle_eth_client_ipaddr(data) == IPACM_FAILURE)
			{
				return IPACM_FAILURE;
			}
		}
		else
		{
			if(((get_client_memptr(eth_client, eth_index)->client_backhaul_prefix[0] == data->ipv6_addr[0]) &&
			   (get_client_memptr(eth_client, eth_index)->client_backhaul_prefix[1] == data->ipv6_addr[1]))||
			   !IPACM_Wan::is_global_ipv6_addr(data->ipv6_addr))
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "construct ETH header and route rules \n");
				if(handle_eth_client_ipaddr(data) == IPACM_FAILURE)
				{
					return IPACM_FAILURE;
				}
			}
			else
			{
				if(handle_neigh_cache_ops(NEIGH_CLIENT_ADD, data) != IPACM_SUCCESS)
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "Failed to add data in neigh cache\n");
					return IPACM_FAILURE;
				}
			}
		}
	}
#else
	/* In case on non L2TP if get_eth_client_index return
	 * invalid then return failure
	 * Moving the check here to avoid code duplicate
	 * for both V4 and V6 scenario
	 */
	if (eth_index == IPACM_INVALID_INDEX)
	{
		IPACM_LOG(IPACM_LOG_ERR, "eth client not found/attached \n");
		return IPACM_FAILURE;
	}

	if(data->iptype == IPA_IP_v4)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "construct ETH header and route rules \n");
		/* Associate with IP and construct RT-rule */
		if(handle_eth_client_ipaddr(data) == IPACM_FAILURE)
		{
			return IPACM_FAILURE;
		}
	}
	else
	{
		if(((get_client_memptr(eth_client, eth_index)->client_backhaul_prefix[0] == data->ipv6_addr[0]) &&
			  (get_client_memptr(eth_client, eth_index)->client_backhaul_prefix[1] == data->ipv6_addr[1]))||
			  !IPACM_Wan::is_global_ipv6_addr(data->ipv6_addr))
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "construct ETH header and route rules \n");
			if(handle_eth_client_ipaddr(data) == IPACM_FAILURE)
			{
				return IPACM_FAILURE;
			}
		}
		else
		{
			if(handle_neigh_cache_ops(NEIGH_CLIENT_ADD, data) != IPACM_SUCCESS)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Failed to add data in neigh cache\n");
				return IPACM_FAILURE;
			}
		}
	}
#endif
#ifdef FEATURE_IPACM_PER_CLIENT_STATS
#ifdef IPA_HW_FNR_STATS
	if(IPACM_Iface::ipacmcfg->ipacm_lan_stats_enable == true)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "hw_fnr_stats_support = %d,index_populated = %d\n",IPACM_Iface::ipacmcfg->hw_fnr_stats_support,get_client_memptr(eth_client,eth_index)->index_populated);
		if(IPACM_Iface::ipacmcfg->hw_fnr_stats_support == true && get_client_memptr(eth_client,eth_index)->index_populated == true)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Per Client DL indices = %d\n", get_client_memptr(eth_client, eth_index)->dl_cnt_idx);
			retval =handle_eth_client_route_rule_ext_v2(data->mac_addr, data->iptype,get_client_memptr(eth_client, eth_index)->dl_cnt_idx);
			IPACM_LOG(IPACM_LOG_DEBUG, "Route install retval = %d\n", retval);
			install_all_qos_route_rule(data->mac_addr, vlan_id, data->ipv6_addr);
		}
		else
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "No Route install with NEIGH as no DL indices\n");
			return IPACM_SUCCESS;
		}
	}
	else
#endif
#endif
#ifdef IPA_L2TP_TUNNEL_UDP
		if(!IPACM_Iface::ipacmcfg->check_l2tp_iface(data->iface_name))
#endif
	{
		if(data->iptype == IPA_IP_v4)
		{
			handle_eth_client_route_rule(data->mac_addr, data->iptype, vlan_id);
			install_all_qos_route_rule(data->mac_addr, vlan_id, NULL);
		}
		else
		{
			if(((get_client_memptr(eth_client, eth_index)->client_backhaul_prefix[0] == data->ipv6_addr[0]) &&
			   (get_client_memptr(eth_client, eth_index)->client_backhaul_prefix[1] == data->ipv6_addr[1]))||
			   !IPACM_Wan::is_global_ipv6_addr(data->ipv6_addr))
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Neighbor received after conntrack. Installing Route rules now...\n");
				handle_eth_client_route_rule(data->mac_addr, data->iptype, vlan_id);
				install_all_qos_route_rule(data->mac_addr, vlan_id, data->ipv6_addr);
			}
		}
	}

	if(IPACM_Iface::ipacmcfg->ipacm_mpdn_enable)
	{
#ifdef IPA_L2TP_TUNNEL_UDP
		if(IPACM_Iface::ipacmcfg->check_l2tp_iface(data->iface_name))
		{
			if(handle_l2tp_neigh(data) == IPACM_FAILURE)
			{
				return IPACM_FAILURE;
			}
		}
		else
		{
			/* Add NAT rules after ipv4 RT rules are set */
			HandleNeighIpAddrAddEvt(data);
		}
#else
		/* Add NAT rules after ipv4 RT rules are set */
		HandleNeighIpAddrAddEvt(data);
#endif

		/* Special handling for VLAN clients in IP passthrough mode.
		 * simillar to IPA_HANDLE_WAN_VLAN_PDN_UP.
		 */
		if ((data->iptype == IPA_IP_v4) &&
			IPACM_Iface::ipacmcfg->is_ip_pass_enabled(device_type,
					data->mac_addr, vlan_id))
		{
			/* Special handling for IPACM_CLIENT_DEVICE_TYPE_USB*/
			if ((device_type != IPACM_CLIENT_DEVICE_TYPE_USB) ||
				(!IPACM_Iface::ipacmcfg->isPrivateSubnet(data->ipv4_addr)))
			{
				/* Check if VLAN PDN is already up and add UL rules. */
				uint8_t mux_id = 0;
				if(!(IPACM_Wan::GetMuxByVid(vlan_id, &mux_id, IPA_IP_v4)))
				{
					ipacm_event_vlan_pdn vlan_data;
					/* create event data and call the handler */
					vlan_data.iptype = IPA_IP_v4;
					vlan_data.mux_id = mux_id;

					if(handle_vlan_pdn_up(&vlan_data))
					{
						IPACM_LOG(IPACM_LOG_ERR, "failed handling v4 VLAN up for VID %d, dev %s\n",
							vlan_id,
							dev_name);
					}
					else
					{
						IPACM_LOG(IPACM_LOG_DEBUG, "handled v4 vlan pdn up for VID %d, dev %s\n",
							vlan_id,
							dev_name);
					}
				}
				else
				{
					IPACM_LOG(IPACM_LOG_ERR, "VLAN PDN not up for VID %d, dev %s\n",
						vlan_id,
						dev_name);
				}
			}
		}
#ifdef IPA_L2TP_TUNNEL_UDP
		if(!IPACM_Iface::ipacmcfg->check_l2tp_iface(data->iface_name) ||
				IPACM_Iface::ipacmcfg->ipacm_l2tp_enable == IPACM_L2TP)
		{
			eth_bridge_post_event(IPA_ETH_BRIDGE_CLIENT_ADD, IPA_IP_MAX, data->mac_addr, NULL, data->iface_name, vlan_id);
		}
#else
		eth_bridge_post_event(IPA_ETH_BRIDGE_CLIENT_ADD, IPA_IP_MAX, data->mac_addr, NULL, data->iface_name, vlan_id);
#endif
	}

	return IPACM_SUCCESS;
}

bool IPACM_Lan::is_vlan_IF(uint16_t vlan_id)
{
	char vlan_iface_name[IPA_RESOURCE_NAME_MAX];
	char vlan_suffix[6];
	uint16_t Ids[IPA_MAX_NUM_OFFLOAD_VLANS] = {0};

#ifdef FEATURE_SOCKSv5
	/* handle socksv5 MPDN logic */
	if (IPACM_Iface::ipacmcfg->ipacm_socksv5_enable)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "MPDN is disabled, return true\n");
		return true;
	}
#endif //FEATURE_SOCKSv5

	/* concatenate the vlan id to the IF name and check iface exists */
	snprintf(vlan_suffix, sizeof(vlan_suffix), ".%d", vlan_id);
	strlcpy(vlan_iface_name, dev_name, sizeof(vlan_iface_name));
	if(strlcat(vlan_iface_name, vlan_suffix, sizeof(vlan_iface_name)) > IPA_RESOURCE_NAME_MAX)
	{
		IPACM_LOG(IPACM_LOG_ERR, "vlan IF name construction failed exceed length (%d)\n", strlen(vlan_iface_name));
		return false;
	}

	if(IPACM_Iface::ipacmcfg->is_added_vlan_iface(vlan_iface_name))
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "found VLAN IF named %s\n", vlan_iface_name);
		return true;
	}

	if(vlan_id > 0)
	{
		if(IPACM_Iface::ipacmcfg->get_iface_vlan_ids(dev_name, Ids))
		{
			IPACM_LOG(IPACM_LOG_ERR, "Failed getting vlan ids for iface %s\n", dev_name);
			return false;
		}
		for(int i = 0; i < IPA_MAX_NUM_OFFLOAD_VLANS; i++)
		{
			if(Ids[i] !=0 && Ids[i] == vlan_id)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "found VLAN IF named %s\n", dev_name);
				return true;
			}
		}
	}
	IPACM_LOG(IPACM_LOG_DEBUG, "couldn't find VLAN IF named %s\n", vlan_iface_name);

	IPACM_LOG(IPACM_LOG_DEBUG, "couldn't find VLAN IF named %s\n", vlan_iface_name);
	return false;
}

int IPACM_Lan::check_vlan_PDNUp(enum ipa_ip_type iptype)
{
	int i = 0;
	ipacm_event_vlan_pdn vlan_data;
	uint16_t Ids[IPA_MAX_NUM_OFFLOAD_VLANS];
	memset(Ids,0, IPA_MAX_NUM_OFFLOAD_VLANS*sizeof(uint16_t));
	uint8_t cnt = 0;

	if(IPACM_Iface::ipacmcfg->get_iface_vlan_ids(dev_name, Ids))
	{
		IPACM_LOG(IPACM_LOG_ERR, "failed getting vlan ids for iface %s\n", dev_name);
		return IPACM_FAILURE;
	}

	if(iptype == IPA_IP_v4)
	{
		for(i = 0; i < IPA_MAX_NUM_OFFLOAD_VLANS; i++)
		{
			uint8_t mux_id = 0;

			if(Ids[i] != 0)
			{
				/* In STA Mode this will return error and continue */
				if(IPACM_Wan::GetMuxByVid(Ids[i], &mux_id, iptype))
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "no v4 vlan up PDN for Id %d\n", Ids[i]);
					continue;
				}
				/* create event data and call the handler */
				memset(&vlan_data, 0, sizeof(vlan_data));
				vlan_data.iptype = iptype;
				vlan_data.mux_id = mux_id;
				vlan_data.VlanID = Ids[i];
				if (IPACM_Wan::is_xlat_by_vid(Ids[i]))
					vlan_data.is_xlat = true;

				if(IPACM_Wan::backhaul_is_sta_mode == false)
				{
					if (IPACM_Wan::is_xlat_by_vid(Ids[i]))
					vlan_data.is_xlat = true;
				}

				IPACM_LOG(IPACM_LOG_INFO, "Push ipv4 handle_vlan_pdn_up mux:%d, VlanID:%d is_xlat: %d\n",
					vlan_data.mux_id, vlan_data.VlanID, vlan_data.is_xlat);
				if(handle_vlan_pdn_up(&vlan_data))
				{
					IPACM_LOG(IPACM_LOG_ERR, "Failed handling v4 VLAN up for VID %d, dev %s\n",
						Ids[i],
						dev_name);
				}
				else
				{
					IPACM_LOG(IPACM_LOG_INFO, "handled v4 vlan pdn up for VID %d, dev %s\n",
						Ids[i],
						dev_name);
				}

				cnt++;
				if(cnt == IPA_MAX_NUM_HW_PDNS)
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "reached max num of v4 offload PDNs, not sending more events\n");
					break;
				}
			}
		}
	}
	else if(iptype == IPA_IP_v6)
	{
#ifdef FEATURE_IPv6CT_DISABLED
		bool firewall_updated = false;
#endif
		for(i = 0; i < IPA_MAX_NUM_OFFLOAD_VLANS; i++)
		{
			uint8_t mux_id = 0;
			if(Ids[i] != 0)
			{
				/* In STA Mode this will return error and continue */
				if(IPACM_Wan::GetMuxByVid(Ids[i], &mux_id, iptype))
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "no v6 vlan up PDN for Id %d\n", Ids[i]);
					continue;
				}
#ifdef FEATURE_IPv6CT_DISABLED
                                if(!firewall_updated)
				{
					configure_v6_ul_firewall();
					firewall_updated = true;
				}
#endif
				modify_ipv6_prefix_flt_rule();
				memset(&vlan_data, 0, sizeof(vlan_data));
				/* create event data and call the handler */
				memset(&vlan_data, 0, sizeof(vlan_data));
				vlan_data.iptype = iptype;
				vlan_data.mux_id = mux_id;
				vlan_data.VlanID = Ids[i];
				if (IPACM_Wan::is_xlat_by_vid(Ids[i]))
					vlan_data.is_xlat = true;

				IPACM_LOG(IPACM_LOG_INFO, "Push ipv6 handle_vlan_pdn_up mux:%d, VlanID:%d is_xlat: %d\n",
					vlan_data.mux_id, vlan_data.VlanID, vlan_data.is_xlat);

				if(handle_vlan_pdn_up(&vlan_data))
				{
					IPACM_LOG(IPACM_LOG_ERR, "Failed handling v6 VLAN up for VID %d, dev %s\n",
						Ids[i],
						dev_name);
				}
				else
				{
					IPACM_LOG(IPACM_LOG_INFO, "handled v6 vlan pdn up for VID %d, dev %s\n",
						Ids[i],
						dev_name);
				}

				cnt++;
				if(cnt == IPA_MAX_NUM_HW_PDNS)
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "reached max num of v6 offload PDNs, not sending more events\n");
					break;
				}
			}
		}
	}
	else
	{
		IPACM_LOG(IPACM_LOG_ERR, "invalid iptype\n");
		return IPACM_FAILURE;
	}

	return IPACM_SUCCESS;
}

int IPACM_Lan::handle_vlan_pdn_up(ipacm_event_vlan_pdn *data, bool set_mux)
{
	int ret = IPACM_SUCCESS;

#ifdef FEATURE_IPACM_PER_CLIENT_STATS
	/* Install filter rules for the client. */
	if(IPACM_Iface::ipacmcfg->ipacm_lan_stats_enable == true)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "feature enabled, enabling per-client stats\n");
		if(enable_per_client_stats(&IPACM_Iface::ipacmcfg->ipacm_lan_stats_enable))
		{
			IPACM_LOG(IPACM_LOG_ERR, "Failed to enable per client stats %d\n", IPACM_Iface::ipacmcfg->ipacm_lan_stats_enable);
			return IPACM_FAILURE;
		}
	}
#endif
	/* checking instance ip_type */
	if((data->iptype != ip_type) && (ip_type != IPA_IP_MAX))
	{
		IPACM_LOG(IPACM_LOG_ERR, "inconsistent iptype. iptype = %d, instance ip_type = %d\n", data->iptype, ip_type);
		return IPACM_FAILURE;
	}

	/* check only add static UL filter rule once */
	if(data->iptype == IPA_IP_v6)
	{
		/* STA Backhaul */
		if(data->mux_id == 0)
		{
			IPACM_LOG(IPACM_LOG_INFO, "Handle vlan pdn up for mux id %d, VID %d\n", data->mux_id, data->VlanID);
			/*For STA Uplink Filter rule */
			ret = handle_wan_up(data->iptype, data->VlanID);
		}
		else
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "IPA_IP_v6 num_dft_rt_v6 %d mux_id: %d modem_ul_v6_set: %d\n", num_dft_rt_v6, data->mux_id, modem_ul_v6_set[0]);
			if(is_mux_up(data->mux_id, data->iptype, data->VlanID))
			{
				IPACM_LOG(IPACM_LOG_ERR, "couldn't set mux up\n");
				return IPACM_FAILURE;
			}

			/*install MTU rule */
			modify_ipv6_prefix_flt_rule();

			/* MTU might have changed. Need to update ipv4 MTU rule if up */
			if (IPACM_Wan::isWanUP(ipa_if_num) || IPACM_Wan::isVlanWanUP())
				modify_private_subnet();

			/* for the first PDN install UL filtering rules */
			if(num_dft_rt_v6 == 1 && modem_ul_v6_set[0] == FALSE)
			{
#ifdef FEATURE_IPV6_NAT
				if(IPACM_Iface::ipacmcfg->ipv6_nat_enable)
				{
					/* construct 1st pass v6NAT flt-rule */
					add_ipv6_nat_ula_prefix_flt_rule();
				}
#endif
				ret = handle_uplink_filter_rule(IPACM_Iface::ipacmcfg->GetExtProp(IPA_IP_v6), data->iptype, data->mux_id, false);
				modem_ul_v6_set[0] = !!num_wan_ul_fl_rule_v6[0];
				if (IPACM_Iface::ipacmcfg->ipacm_qos_enable)
				{
					modem_ul_v6_set[1] = !!num_wan_ul_fl_rule_v6[1];
					modem_ul_v6_set[2] = !!num_wan_ul_fl_rule_v6[2];
					modem_ul_v6_set[3] = !!num_wan_ul_fl_rule_v6[3];
					modem_ul_v6_set[4] = !!num_wan_ul_fl_rule_v6[4];
				}
			}
			/* for the next PDNs only notify modem about new MUX IDs */
			else
			{
				ret = handle_uplink_filter_rule(IPACM_Iface::ipacmcfg->GetExtProp(IPA_IP_v6), data->iptype, data->mux_id, true);
			}
		}
	}
	else
	{
		if(data->mux_id == 0)
		{
			IPACM_LOG(IPACM_LOG_INFO, "Handle vlan pdn up for mux id %d, VID %d\n", data->mux_id, data->VlanID);
			/*For STA Uplink Filter rule */
			ret = handle_wan_up(data->iptype, data->VlanID);
		}
		else
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "IPA_IP_v4 mux_id: %d, modem_ul_v4_set %d\n", data->mux_id, modem_ul_v4_set[0]);
			if(is_mux_up(data->mux_id, data->iptype, data->VlanID))
			{
				IPACM_LOG(IPACM_LOG_ERR, "mux id %d is already up for VID %d\n", data->mux_id, data->VlanID);
				return IPACM_FAILURE;
			}

			/*install MTU rule */
			modify_private_subnet();

			/* MTU might have changed. Need to update ipv6 MTU rule if up */
			if (IPACM_Wan::isWanUP_V6(ipa_if_num) || IPACM_Wan::isVlanWanUP_V6())
				modify_ipv6_prefix_flt_rule();

			/* for the first PDN install UL filtering rules */
			if(modem_ul_v4_set[0] == false)
			{
				ret = handle_uplink_filter_rule(IPACM_Iface::ipacmcfg->GetExtProp(IPA_IP_v4), data->iptype, data->mux_id, false, true);
				modem_ul_v4_set[0] = !!num_wan_ul_fl_rule_v4[0];
				if (IPACM_Iface::ipacmcfg->ipacm_qos_enable)
				{
					modem_ul_v4_set[1] = !!num_wan_ul_fl_rule_v4[1];
					modem_ul_v4_set[2] = !!num_wan_ul_fl_rule_v4[2];
					modem_ul_v4_set[3] = !!num_wan_ul_fl_rule_v4[3];
					modem_ul_v4_set[4] = !!num_wan_ul_fl_rule_v4[4];
				}
			}
			/* for the next PDNs only notify modem about new MUX IDs */
			else
			{
					ret = handle_uplink_filter_rule(IPACM_Iface::ipacmcfg->GetExtProp(IPA_IP_v4), data->iptype, data->mux_id, true, true);
			}

			if (data->is_xlat)
			{
				if (get_pdn_xlat_ctx(data->mux_id, data->VlanID) == IPACM_FAILURE)
				{
					add_pdn_xlat_ctx(data->mux_id, data->VlanID);
					if (handle_mpdn_ul_xlat_filter_rule(IPACM_Iface::ipacmcfg->GetExtProp(IPA_IP_v4),
								data->iptype, data->mux_id, data->VlanID))
					{
						remove_pdn_xlat_ctx(data->mux_id, data->VlanID);
						IPACM_LOG(IPACM_LOG_ERR, "Failed to install xlat rules\n");
						return IPACM_FAILURE;
					}
				}
				else
					IPACM_LOG(IPACM_LOG_DEBUG, "XLAT filter rules already set for PDN : %d, vlan : %d\n",data->mux_id, data->VlanID);
			}
		}
	}

	#ifdef FEATURE_IPACM_PER_CLIENT_STATS
	/* Install filter rules for the client. */
	if (IPACM_Iface::ipacmcfg->ipacm_lan_stats_enable == true)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "install per client filter rules mux_id: %d, iptype %d\n", data->mux_id, data->iptype);
		ret = install_uplink_filter_rule(IPACM_Iface::ipacmcfg->GetExtProp(data->iptype), data->iptype, data->mux_id);
	}
	#endif


	if (ret == IPACM_SUCCESS)
	{
		if(set_mux && set_mux_up(data->mux_id, data->iptype, data->VlanID))
		{
			IPACM_LOG(IPACM_LOG_ERR, "couldn't set mux up for %d, iptype %d\n", data->mux_id, data->iptype);
			return IPACM_FAILURE;
		}
	}
	else
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed installing UL rules. Don't set mux up for mux id %d\n", data->mux_id);
		/* Unwind: any rules that may have been partially installed must be removed,
		 * otherwise a failed UP after a completed DOWN strands the VID with rules
		 * on no valid backhaul. */
		if(data->iptype == IPA_IP_v6)
		{
			if (num_wan_ul_fl_rule_v6[0] > 0)
				del_ul_flt_rules(IPA_IP_v6);
			modem_ul_v6_set[0] = false;
		}
		else
		{
			if(num_wan_ul_fl_rule_v4[0] > 0)
				del_ul_flt_rules(IPA_IP_v4);
			modem_ul_v4_set[0] = false;
		}
	}
	IPACM_LOG(IPACM_LOG_DEBUG, "ret: %d, modem_ul_v4_set: %d, modem_ul_v6_set: %d\n", ret, modem_ul_v4_set[0], modem_ul_v6_set[0]);

	return ret;
}

int IPACM_Lan::handle_vlan_pdn_down(ipacm_event_vlan_pdn *data)
{
	bool notif_only = false;
	int xlat_pdn_ctx_id;

	if(data->iptype == IPA_IP_v4)
	{
		if(data->mux_id == 0)
		{
			if(handle_wan_down(true, data->mux_id, data->VlanID))
			{
				IPACM_LOG(IPACM_LOG_ERR, "STA flt v4 rule deletion failed\n");
				return IPACM_FAILURE;
			}
		}
		else
		{
			/* if we still have vlan pdns up notify only */
			if(set_mux_down(data->mux_id, data->iptype, data->VlanID))
				return IPACM_FAILURE;

			if(is_any_mux_up(data->iptype) == true)
				notif_only = true;

#ifdef FEATURE_SOCKSv5
			/* socksv5 case */
			if (IPACM_Iface::ipacmcfg->ipacm_socksv5_enable &&
				(IPACM_Wan::isWanUP(ipa_if_num) || IPACM_Wan::isVlanWanUP()))
				notif_only = true;
#endif //FEATURE_SOCKSv5
			xlat_pdn_ctx_id = get_pdn_xlat_ctx(data->mux_id, data->VlanID);
			if (xlat_pdn_ctx_id != -1)
			{
				delete_mdpn_ul_xlat_filter_rule(data->mux_id);
				remove_pdn_xlat_ctx(data->mux_id, data->VlanID);
			}

			/* Clean up MTU rule */
			modify_private_subnet();

			if(!notif_only)
			{
				if(del_ul_flt_rules(IPA_IP_v4))
				{
					return IPACM_FAILURE;
				}
			}
			/* only notify if mux is down */
			if(!is_mux_up(data->mux_id, data->iptype, 0) && notify_flt_removed(data->mux_id))
			{
				return IPACM_FAILURE;
			}
		}
	}
	else if (data->iptype == IPA_IP_v6)
	{
		if(handle_neigh_cache_ops(NEIGH_CLIENT_DEL_PREFIX, data->ipv6_prefix, data->VlanID) == IPACM_SUCCESS)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Deleted ipv6 address from neigh cache with prefix 0x%08x:%08x\n",
				data->ipv6_prefix[0],data->ipv6_prefix[1]);
		}

		if(data->mux_id == 0)
		{
			if(handle_wan_down_v6(true, true, data->VlanID))
			{
				IPACM_LOG(IPACM_LOG_ERR, "STA flt v6 rule deletion failed\n");
				return IPACM_FAILURE;
			}
		}
		else
		{
			//LTE case delete routing rule of client with associated mux_id
			if(data->VlanID > 0)
			{
				handle_lan_client_reset_rt(IPA_IP_v6, data->VlanID);
				IPACM_LOG(IPACM_LOG_DEBUG, "successfully deleted v6 rt: vid %d for mux id %d, dev %s\n",
									data->VlanID, data->mux_id, dev_name);
			}
			else if(data->VlanID == 0)
			{
				for(int i = 0; i < IPA_MAX_NUM_HW_PDNS; i++)
				{
					if(v6_mux_up[i].mux_id == data->mux_id)
					{
						for(int j = 0; j < IPA_MAX_NUM_SW_PDNS; j++)
						{
							if(v6_mux_up[i].associated_VIDs[j] != 0)
							{
								/* reset vlan client ipv6 rt-rules */
								handle_lan_client_reset_rt(IPA_IP_v6, v6_mux_up[i].associated_VIDs[j]);
								IPACM_LOG(IPACM_LOG_DEBUG, "successfully deleted v6 rt: vid %d for mux id %d, dev %s, i = %d, j = %d, VID_cnt = %d \n",
									v6_mux_up[i].associated_VIDs[j], v6_mux_up[i].mux_id, dev_name, i, j, v6_mux_up[i].VID_cnt);
							}
						}
					}
				}
			}

			/* if we still have vlan pdns up notify only */
			if(set_mux_down(data->mux_id, data->iptype, data->VlanID))
				return IPACM_FAILURE;

			if(is_any_mux_up(data->iptype) == true)
				notif_only = true;

#ifdef FEATURE_SOCKSv5
			/* socksv5 case */
			if (IPACM_Iface::ipacmcfg->ipacm_socksv5_enable &&
				(IPACM_Wan::isWanUP_V6(ipa_if_num) || IPACM_Wan::isVlanWanUP_V6()))
				notif_only = true;
#endif //FEATURE_SOCKSv5

			/* prefixes list updated, install rules accordingly */
			modify_ipv6_prefix_flt_rule();

			if(!notif_only)
			{
				if(del_ul_flt_rules(IPA_IP_v6))
				{
					return IPACM_FAILURE;
				}
			}
			/* only notify if mux is down */
			if(!is_mux_up(data->mux_id, data->iptype, 0) && notify_flt_removed(data->mux_id))
				return IPACM_FAILURE;
		}
	}
	/* v4 and v6 were up and now down (rmnet_dataX is down)*/
	else
	{
		bool notif_only_v6 = false;

		if(handle_neigh_cache_ops(NEIGH_CLIENT_DEL_PREFIX, data->ipv6_prefix, data->VlanID) == IPACM_SUCCESS)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Deleted ipv6 address from neigh cache with prefix 0x%08x:%08x\n",
				data->ipv6_prefix[0],data->ipv6_prefix[1]);
		}

		if(data->mux_id == 0)
		{
			if(handle_wan_down(true, data->mux_id, data->VlanID))
			{
				IPACM_LOG(IPACM_LOG_ERR, "STA flt v4 rule deletion failed\n");
				return IPACM_FAILURE;
			}
			if(handle_wan_down_v6(true, true, data->VlanID))
			{
				IPACM_LOG(IPACM_LOG_ERR, "STA flt v6 rule deletion failed\n");
				return IPACM_FAILURE;
			}
		}
		else
		{
			//LTE case delete routing rule of client with associated mux_id
			if(data->VlanID > 0)
			{
				handle_lan_client_reset_rt(IPA_IP_v6, data->VlanID);
				IPACM_LOG(IPACM_LOG_DEBUG, "successfully deleted v6 rt: vid %d for mux id %d, dev %s\n",
									data->VlanID, data->mux_id, dev_name);
			}
			else if(data->VlanID == 0)
			{
				for(int i = 0; i < IPA_MAX_NUM_HW_PDNS; i++)
				{
					if(v6_mux_up[i].mux_id == data->mux_id)
					{
						for(int j = 0; j < IPA_MAX_NUM_SW_PDNS; j++)
						{
							if(v6_mux_up[i].associated_VIDs[j] != 0)
							{
								/* reset vlan client ipv6 rt-rules */
								handle_lan_client_reset_rt(IPA_IP_v6, v6_mux_up[i].associated_VIDs[j]);
								IPACM_LOG(IPACM_LOG_DEBUG, "successfully deleted v6 rt: vid %d for mux id %d, dev %s, i = %d, j = %d, VID_cnt = %d \n",
									v6_mux_up[i].associated_VIDs[j], v6_mux_up[i].mux_id, dev_name, i, j, v6_mux_up[i].VID_cnt);
							}
						}
					}
				}
			}

			/* if we still have vlan pdns up notify only */
			if(set_mux_down(data->mux_id, IPA_IP_v4, data->VlanID))
				return IPACM_FAILURE;

			if(is_any_mux_up(IPA_IP_v4) == true)
				notif_only = true;

#ifdef FEATURE_SOCKSv5
			/* socksv5 case */
			if (IPACM_Iface::ipacmcfg->ipacm_socksv5_enable &&
				((IPACM_Wan::isWanUP(ipa_if_num) || IPACM_Wan::isVlanWanUP()) ||
				(IPACM_Wan::isWanUP(ipa_if_num) || IPACM_Wan::isVlanWanUP())))
				notif_only = true;
#endif //FEATURE_SOCKSv5

			/* Clean up MTU rule */
			modify_private_subnet();

			xlat_pdn_ctx_id = get_pdn_xlat_ctx(data->mux_id, data->VlanID);

			if (xlat_pdn_ctx_id != -1)
			{
				delete_mdpn_ul_xlat_filter_rule(data->mux_id);
				remove_pdn_xlat_ctx(data->mux_id, data->VlanID);
			}

			if(!notif_only)
			{
				if(del_ul_flt_rules(IPA_IP_v4))
				{
					return IPACM_FAILURE;
				}
			}

			/* need to notify once for v4 */
			if(!is_mux_up(data->mux_id, IPA_IP_v4, 0) && notify_flt_removed(data->mux_id))
				return IPACM_FAILURE;

			/* if we still have vlan pdns up notify only */
			if(set_mux_down(data->mux_id, IPA_IP_v6, data->VlanID))
				return IPACM_FAILURE;

			if(is_any_mux_up(IPA_IP_v6) == true)
				notif_only_v6 = true;

			/* prefixes list updated, install rules accordingly */
			modify_ipv6_prefix_flt_rule();
			if(!notif_only_v6)
			{
				if(del_ul_flt_rules(IPA_IP_v6))
				{
					return IPACM_FAILURE;
				}
			}

			/* need to notify once for v6 */
			if(!is_mux_up(data->mux_id, IPA_IP_v6, 0) && notify_flt_removed(data->mux_id))
				return IPACM_FAILURE;
		}
	}

	return IPACM_SUCCESS;
}
#endif

int IPACM_Lan::handle_del_ipv6_addr(ipacm_event_data_all *data)
{
	uint32_t tx_index;
	uint32_t rt_hdl;
	int num_v6 =0, clnt_indx;
	uint16_t vlan_id = 0;
	std::list <ipacm_event_data_all>::iterator it;

#ifdef FEATURE_VLAN_MPDN
	if(is_vlan_event(data->iface_name))
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "handling vlan ETH client del v6 ip address for iface %s\n", data->iface_name);
		if(IPACM_Iface::ipacmcfg->get_vlan_id(data->iface_name, &vlan_id))
		{
			IPACM_LOG(IPACM_LOG_ERR, "Failed getting vlan id for iface %s\n", data->iface_name);
			return IPACM_FAILURE;
		}
	}
#endif

	clnt_indx = get_eth_client_index(data->mac_addr, vlan_id);
	if (clnt_indx == IPACM_INVALID_INDEX)
	{
		IPACM_LOG(IPACM_LOG_ERR, "eth client not found/attached \n");
		return IPACM_FAILURE;
	}

	if(data->iptype == IPA_IP_v6)
	{
		if ((data->ipv6_addr[0] == 0) && (data->ipv6_addr[1] == 0) &&
			(data->ipv6_addr[2] == 0) || (data->ipv6_addr[3] == 0))
		{
			IPACM_LOG(IPACM_LOG_WARN, "Received invalid IPv6 address\n");
		}

		IPACM_LOG(IPACM_LOG_DEBUG, "ipv6 address got: 0x%x:%x:%x:%x\n",
			data->ipv6_addr[0], data->ipv6_addr[1], data->ipv6_addr[2], data->ipv6_addr[3]);

		/* Delete QOS rules. */
		if (IPACM_Iface::ipacmcfg->ipacm_qos_enable)
			delete_client_qos_rule(data->mac_addr, vlan_id, IPA_IP_v6, data->ipv6_addr);

		if(handle_neigh_cache_ops(NEIGH_CLIENT_DEL, data->ipv6_addr, vlan_id) == IPACM_SUCCESS)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Deleted ipv6 address from neigh cache v6_addr: 0x%08x:%08x:0x%08x:%08x\n",
				data->ipv6_addr[0],data->ipv6_addr[1],data->ipv6_addr[2],data->ipv6_addr[3]);
		}

		for (num_v6 = 0; num_v6 < get_client_memptr(eth_client, clnt_indx)->ipv6_set; ++num_v6)
		{
			if (data->ipv6_addr[0] == get_client_memptr(eth_client, clnt_indx)->v6_addr[num_v6][0] &&
				data->ipv6_addr[1] == get_client_memptr(eth_client, clnt_indx)->v6_addr[num_v6][1] &&
				data->ipv6_addr[2] == get_client_memptr(eth_client, clnt_indx)->v6_addr[num_v6][2] &&
				data->ipv6_addr[3] == get_client_memptr(eth_client, clnt_indx)->v6_addr[num_v6][3])
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "ipv6 addr is found at position:%d for client:%d\n", num_v6, clnt_indx);
				break;
			}
		}
		if (num_v6 == get_client_memptr(eth_client, clnt_indx)->ipv6_set)
		{
			IPACM_LOG(IPACM_LOG_WARN, "ipv6 addr is not found\n");
			return IPACM_FAILURE;
		}

		for(tx_index = 0; tx_index < iface_query->num_tx_props; tx_index++)
		{
			if((tx_prop->tx[tx_index].ip == IPA_IP_v6) && (get_client_memptr(eth_client, clnt_indx)->route_rule_set_v6 != 0))
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Delete client index %d ipv6 RT-rules for %d-st ipv6 for tx:%d\n", clnt_indx, num_v6, tx_index);
				rt_hdl = get_client_memptr(eth_client, clnt_indx)->eth_rt_hdl[tx_index].eth_rt_rule_hdl_v6[num_v6];
				if(m_routing.DeleteRoutingHdl(rt_hdl, IPA_IP_v6) == false)
				{
					return IPACM_FAILURE;
				}
				rt_hdl = get_client_memptr(eth_client, clnt_indx)->eth_rt_hdl[tx_index].eth_rt_rule_hdl_v6_wan[num_v6];
				if(m_routing.DeleteRoutingHdl(rt_hdl, IPA_IP_v6) == false)
				{
					return IPACM_FAILURE;
				}
				get_client_memptr(eth_client, clnt_indx)->ipv6_set--;
				get_client_memptr(eth_client, clnt_indx)->route_rule_set_v6--;

				for(num_v6;num_v6< get_client_memptr(eth_client, clnt_indx)->ipv6_set;num_v6++)
				{
					get_client_memptr(eth_client, clnt_indx)->v6_addr[num_v6][0] =
						get_client_memptr(eth_client, clnt_indx)->v6_addr[num_v6+1][0];
					get_client_memptr(eth_client, clnt_indx)->v6_addr[num_v6][1] =
						get_client_memptr(eth_client, clnt_indx)->v6_addr[num_v6+1][1];
					get_client_memptr(eth_client, clnt_indx)->v6_addr[num_v6][2] =
						get_client_memptr(eth_client, clnt_indx)->v6_addr[num_v6+1][2];
					get_client_memptr(eth_client, clnt_indx)->v6_addr[num_v6][3] =
						get_client_memptr(eth_client, clnt_indx)->v6_addr[num_v6+1][3];
					get_client_memptr(eth_client, clnt_indx)->eth_rt_hdl[tx_index].eth_rt_rule_hdl_v6[num_v6] =
						get_client_memptr(eth_client, clnt_indx)->eth_rt_hdl[tx_index].eth_rt_rule_hdl_v6[num_v6+1];
					get_client_memptr(eth_client, clnt_indx)->eth_rt_hdl[tx_index].eth_rt_rule_hdl_v6_wan[num_v6] =
						get_client_memptr(eth_client, clnt_indx)->eth_rt_hdl[tx_index].eth_rt_rule_hdl_v6_wan[num_v6+1];
				}
			}
		}
	}
	return IPACM_SUCCESS;
}

int IPACM_Lan::notify_flt_removed(uint8_t mux_id)
{
	ipa_fltr_installed_notif_req_msg_v01 flt_index;
	int fd;

	fd = open(IPA_DEVICE_NAME, O_RDWR);
	if(0 == fd)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed opening %s.\n", IPA_DEVICE_NAME);
		return IPACM_FAILURE;
	}

	if (rx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Rx prop is NULL, return\n");
		return IPACM_SUCCESS;
	}
	memset(&flt_index, 0, sizeof(flt_index));
	flt_index.source_pipe_index = ioctl(fd, IPA_IOC_QUERY_EP_MAPPING, rx_prop->rx[0].src_pipe);
	flt_index.install_status = IPA_QMI_RESULT_SUCCESS_V01;
#ifndef FEATURE_IPA_V3
	flt_index.filter_index_list_len = 0;
#else /* defined (FEATURE_IPA_V3) */
	flt_index.rule_id_valid = 1;
	flt_index.rule_id_len = 0;
#endif
	flt_index.embedded_pipe_index_valid = 1;
	flt_index.embedded_pipe_index = ioctl(fd, IPA_IOC_QUERY_EP_MAPPING, IPA_CLIENT_APPS_LAN_WAN_PROD);
	flt_index.retain_header_valid = 1;
	flt_index.retain_header = 0;
	flt_index.embedded_call_mux_id_valid = 1;
	flt_index.embedded_call_mux_id = mux_id;

	if(false == m_filtering.SendFilteringRuleIndex(&flt_index))
	{
		IPACM_LOG(IPACM_LOG_ERR, "Error sending filtering rule index, aborting...\n");
		close(fd);
		return IPACM_FAILURE;
	}

	close(fd);
	return IPACM_SUCCESS;
}

/* delete filter rule for wan_down event for IPv4*/
int IPACM_Lan::handle_wan_down(bool is_sta_mode, uint8_t mux_id, uint16_t vid)
{
	int i = 0;

	IPACM_LOG(IPACM_LOG_DEBUG, "Received handle_wan_down is_sta_mode %d, ipa_if_cate  %d \n",is_sta_mode, ipa_if_cate);
	if (rx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Rx prop is NULL, return\n");
		return IPACM_SUCCESS;
	}

	if(is_sta_mode == false)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "LTE mode - Wan_down for mux_id: %d\n", mux_id);
		if(del_ul_flt_rules(IPA_IP_v4))
			return IPACM_FAILURE;

		if(notify_flt_removed(mux_id))
			return IPACM_FAILURE;
	}
	else
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "STA mode - Wan_down for mux_id: %d\n", mux_id);
		/* currently support only all vlans switch to STA or LTE, not partial vlans */
		for(i = 0; i < IPA_MAX_NUM_OFFLOAD_VLANS; i++)
		{
			if((vid == 0) || (vlan_sta_info[i].vlan_id == vid))
			{
				if (vlan_sta_info[i].v4_flt_hdl != 0)
				{
					if (m_filtering.DeleteFilteringHdls(&vlan_sta_info[i].v4_flt_hdl, IPA_IP_v4, 1) == false)
					{
						IPACM_LOG(IPACM_LOG_ERR, "Error Deleting RuleTable(1) to Filtering, aborting...\n");
						return IPACM_FAILURE;
					}
					IPACM_Iface::ipacmcfg->decreaseFltRuleCount(rx_prop->rx[0].src_pipe, IPA_IP_v4, 1);
					vlan_sta_info[i].v4_flt_hdl = 0;
					if (vlan_sta_info[i].v6_flt_hdl == 0)
						vlan_sta_info[i].vlan_id = 0;
				}
			}
		}
	}

#ifdef FEATURE_VLAN_MPDN
	/* clean MTU rules if needed */
	if (IPACM_Iface::ipacmcfg->ipacm_mpdn_enable)
	{
		if(ipa_if_cate == ODU_IF && strncmp(dev_name, ETH_INTF, sizeof(dev_name)) == 0 &&
			num_wan_subnet_rules == 0)
		{
			IPACM_Iface::odu_subnet_fl_rule_hdl[IPA_IP_v4] = 0;
		}
		return modify_private_subnet();
	}
	else
#endif
	{
		if (m_filtering.DeleteFilteringHdls(&private_fl_rule_hdl[0][IPACM_Iface::ipacmcfg->ipa_num_private_subnet], IPA_IP_v4, 1) == false)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Error deleting MTU rule for private subnet, aborting...\n");
			return IPACM_FAILURE;
		}
		/* need to reset handle so link down cleanup is good */
		private_fl_rule_hdl[0][IPACM_Iface::ipacmcfg->ipa_num_private_subnet] = 0;
		IPACM_Iface::ipacmcfg->decreaseFltRuleCount(rx_prop->rx[0].src_pipe, IPA_IP_v4, 1);
	}

	return IPACM_SUCCESS;
}

/* handle new_address event*/
int IPACM_Lan::handle_addr_evt(ipacm_event_data_addr *data)
{
	struct ipa_ioc_add_rt_rule *rt_rule = NULL;
	struct ipa_rt_rule_add *rt_rule_entry = NULL;
	const int NUM_RULES = 1;
	int num_ipv6_addr = 0;
	int res = IPACM_SUCCESS;

	IPACM_LOG(IPACM_LOG_DEBUG, "set route/filter rule ip-type: %d \n", data->iptype);

	if (rx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "No rx properties registered for iface %s\n", dev_name);
		return IPACM_SUCCESS;
	}

/* Add private subnet*/
#ifdef FEATURE_IPA_ANDROID
	if (data->iptype == IPA_IP_v4)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "current IPACM private subnet_addr number(%d)\n", IPACM_Iface::ipacmcfg->ipa_num_private_subnet);
		if_ipv4_subnet = (data->ipv4_addr >> 8) << 8;
		IPACM_LOG(IPACM_LOG_DEBUG, " Add IPACM private subnet_addr as: 0x%x \n", if_ipv4_subnet);
		if(IPACM_Iface::ipacmcfg->AddPrivateSubnet(if_ipv4_subnet, ipa_if_num) == false)
		{
			IPACM_LOG(IPACM_LOG_ERR, " can't Add IPACM private subnet_addr as: 0x%x \n", if_ipv4_subnet);
		}
	}
#endif /* defined(FEATURE_IPA_ANDROID)*/

	/* Update the IP Type. */
	config_ip_type(data->iptype);

	if (data->iptype == IPA_IP_v4)
	{
		rt_rule = (struct ipa_ioc_add_rt_rule *)
			 calloc(1, sizeof(struct ipa_ioc_add_rt_rule) +
							NUM_RULES * sizeof(struct ipa_rt_rule_add));

		if (!rt_rule)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Error Locate ipa_ioc_add_rt_rule memory...\n");
			return IPACM_FAILURE;
		}

		rt_rule->commit = 1;
		rt_rule->num_rules = NUM_RULES;
		rt_rule->ip = data->iptype;
		rt_rule_entry = &rt_rule->rules[0];
		rt_rule_entry->at_rear = false;
		rt_rule_entry->rule.dst = IPA_CLIENT_APPS_LAN_CONS;  //go to A5
		rt_rule_entry->rule.attrib.attrib_mask = IPA_FLT_DST_ADDR;
		strlcpy(rt_rule->rt_tbl_name, IPACM_Iface::ipacmcfg->rt_tbl_lan_v4.name, sizeof(rt_rule->rt_tbl_name));
		rt_rule_entry->rule.attrib.u.v4.dst_addr      = data->ipv4_addr;
		rt_rule_entry->rule.attrib.u.v4.dst_addr_mask = 0xFFFFFFFF;
#ifdef FEATURE_IPA_V3
		rt_rule_entry->rule.hashable = true;
#endif
		if (false == m_routing.AddRoutingRule(rt_rule))
		{
			IPACM_LOG(IPACM_LOG_ERR, "Routing rule addition failed!\n");
			res = IPACM_FAILURE;
			goto fail;
		}
		else if (rt_rule_entry->status)
		{
			IPACM_LOG(IPACM_LOG_ERR, "rt rule adding failed. Result=%d\n", rt_rule_entry->status);
			res = rt_rule_entry->status;
			goto fail;
		}
		dft_rt_rule_hdl[0] = rt_rule_entry->rt_rule_hdl;
		IPACM_LOG(IPACM_LOG_INFO, "Added IPV4 iface rt-rule for %s hdl1=0x%x\n", dev_name, dft_rt_rule_hdl[0]);
		/* ICMP rule is 1st to keep consistent with v6 and to use as offset for L2L rules */
		install_ipv4_icmp_flt_rule();
		/* initial fragment/multicast/broadcast/filter rule. Fragment has set_rear = false, will be above icmp rule */
		init_fl_rule(data->iptype);

#ifdef FEATURE_L2TP
		if((IPACM_Iface::ipacmcfg->ipacm_l2tp_enable == IPACM_L2TP) &&
			ipa_if_cate == WLAN_IF)
		{
			add_tcp_syn_flt_rule(data->iptype);
		}
#endif

		for (int j = 0; j < rx_prop->num_rx_props / 2 && j < IPA_MAX_NUM_PROPS; j++)
		{
			/* populate the flt rule offset for eth bridge (offset = icmp) */
			eth_bridge_flt_rule_offset[j][data->iptype] = ipv4_icmp_flt_rule_hdl[j][0];
			/* populate the flt rule offset for mtu_offset (offset = broadcast rule)*/
			mtu_flt_rule_offset[j][data->iptype] = dft_v4fl_rule_hdl[j][IPV4_DEFAULT_FILTERTING_RULES - 1];
		}
		
		eth_bridge_post_event(IPA_ETH_BRIDGE_IFACE_UP, IPA_IP_v4, NULL, NULL, NULL);
#if defined(FEATURE_VLAN_MPDN)
		/* Post IPA_ETH_BRIDGE_ADD_VLAN_ID event for all vlan-interfaces that are created before physical netdev. */
		IPACM_Iface::ipacmcfg->post_eth_bridge_add_vlan_id_event(data->iface_name);
#endif
	}
	else
	{
		/* check if see that v6-addr already or not*/
		for(num_ipv6_addr=0;num_ipv6_addr<num_dft_rt_v6;num_ipv6_addr++)
		{
			if((ipv6_addr[num_ipv6_addr][0] == data->ipv6_addr[0]) &&
			   (ipv6_addr[num_ipv6_addr][1] == data->ipv6_addr[1]) &&
			   (ipv6_addr[num_ipv6_addr][2] == data->ipv6_addr[2]) &&
			   (ipv6_addr[num_ipv6_addr][3] == data->ipv6_addr[3]))
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "ipv6_addr already added\n");
				return IPACM_FAILURE;
			}
		}

		rt_rule = (struct ipa_ioc_add_rt_rule *)
			 calloc(1, sizeof(struct ipa_ioc_add_rt_rule) +
							NUM_RULES * sizeof(struct ipa_rt_rule_add));

		if (!rt_rule)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Error Locate ipa_ioc_add_rt_rule memory...\n");
			return IPACM_FAILURE;
		}

		rt_rule->commit = 1;
		rt_rule->num_rules = NUM_RULES;
		rt_rule->ip = data->iptype;
		strlcpy(rt_rule->rt_tbl_name, IPACM_Iface::ipacmcfg->rt_tbl_v6.name, sizeof(rt_rule->rt_tbl_name));

		rt_rule_entry = &rt_rule->rules[0];
		rt_rule_entry->at_rear = false;
		rt_rule_entry->rule.dst = IPA_CLIENT_APPS_LAN_CONS;  //go to A5
		rt_rule_entry->rule.attrib.attrib_mask = IPA_FLT_DST_ADDR;
		rt_rule_entry->rule.attrib.u.v6.dst_addr[0] = data->ipv6_addr[0];
		rt_rule_entry->rule.attrib.u.v6.dst_addr[1] = data->ipv6_addr[1];
		rt_rule_entry->rule.attrib.u.v6.dst_addr[2] = data->ipv6_addr[2];
		rt_rule_entry->rule.attrib.u.v6.dst_addr[3] = data->ipv6_addr[3];
		rt_rule_entry->rule.attrib.u.v6.dst_addr_mask[0] = 0xFFFFFFFF;
		rt_rule_entry->rule.attrib.u.v6.dst_addr_mask[1] = 0xFFFFFFFF;
		rt_rule_entry->rule.attrib.u.v6.dst_addr_mask[2] = 0xFFFFFFFF;
		rt_rule_entry->rule.attrib.u.v6.dst_addr_mask[3] = 0xFFFFFFFF;
		ipv6_addr[num_dft_rt_v6][0] = data->ipv6_addr[0];
		ipv6_addr[num_dft_rt_v6][1] = data->ipv6_addr[1];
		ipv6_addr[num_dft_rt_v6][2] = data->ipv6_addr[2];
		ipv6_addr[num_dft_rt_v6][3] = data->ipv6_addr[3];
#ifdef FEATURE_IPA_V3
		rt_rule_entry->rule.hashable = true;
#endif
		if (false == m_routing.AddRoutingRule(rt_rule))
		{
			IPACM_LOG(IPACM_LOG_ERR, "ERROR: Routing rule addition failed!\n");
			res = IPACM_FAILURE;
			goto fail;
		}
		else if (rt_rule_entry->status)
		{
			IPACM_LOG(IPACM_LOG_ERR, "ERROR: rt rule adding failed. Result=%d\n", rt_rule_entry->status);
			res = rt_rule_entry->status;
			goto fail;
		}
		dft_rt_rule_hdl[MAX_DEFAULT_v4_ROUTE_RULES + 2*num_dft_rt_v6] = rt_rule_entry->rt_rule_hdl;

		/* setup same rule for v6_wan table*/
		strlcpy(rt_rule->rt_tbl_name, IPACM_Iface::ipacmcfg->rt_tbl_wan_v6.name, sizeof(rt_rule->rt_tbl_name));
		if (false == m_routing.AddRoutingRule(rt_rule))
		{
			IPACM_LOG(IPACM_LOG_ERR, "Routing rule addition failed!\n");
			res = IPACM_FAILURE;
			goto fail;
		}
		else if (rt_rule_entry->status)
		{
			IPACM_LOG(IPACM_LOG_ERR, "rt rule adding failed. Result=%d\n", rt_rule_entry->status);
			res = rt_rule_entry->status;
			goto fail;
		}
		dft_rt_rule_hdl[MAX_DEFAULT_v4_ROUTE_RULES + 2*num_dft_rt_v6+1] = rt_rule_entry->rt_rule_hdl;

		IPACM_LOG(IPACM_LOG_INFO, "Successfully installed WAN v6 route rules for %s with hdl: 0x%x 0x%x."
				 " num_dft_rt_v6: %d\n", dev_name, 
				dft_rt_rule_hdl[MAX_DEFAULT_v4_ROUTE_RULES + 2*num_dft_rt_v6],
				dft_rt_rule_hdl[MAX_DEFAULT_v4_ROUTE_RULES + 2*num_dft_rt_v6+1], num_dft_rt_v6);

		if (num_dft_rt_v6 == 0)
		{
			/* Always adding tcp syn SW-exception rule for MSS clamping support */
			add_tcp_syn_flt_rule(data->iptype);

#ifdef FEATURE_L2TP
			if (IPACM_Iface::ipacmcfg->ipacm_l2tp_enable == IPACM_L2TP)
			{
				if(ipa_if_cate == ODU_IF)
				{
#ifndef IPA_L2TP_TUNNEL_UDP
					add_tcp_syn_flt_rule_l2tp(IPA_IP_v4);
					add_tcp_syn_flt_rule_l2tp(IPA_IP_v6);
#endif
				}
			}
#endif
			install_ipv6_icmp_flt_rule();

			eth_bridge_post_event(IPA_ETH_BRIDGE_IFACE_UP, IPA_IP_v6, NULL, NULL, NULL);

			init_fl_rule(data->iptype);

			for (int j = 0; j < rx_prop->num_rx_props / 2 && j < IPA_MAX_NUM_PROPS; j++)
			{
				/* populate the flt rule offset for eth bridge */
				eth_bridge_flt_rule_offset[j][data->iptype] = ipv6_icmp_flt_rule_hdl[j][0];
				/* populate the mtu_rule_offset */
				mtu_flt_rule_offset[j][data->iptype] = dft_v6fl_rule_hdl[j][m_ipv6_default_filterting_rules_count[j] - 1];
			}
#ifdef FEATURE_L2TP
			if (IPACM_Iface::ipacmcfg->ipacm_l2tp_enable == IPACM_L2TP ||
					IPACM_Iface::ipacmcfg->ipacm_l2tp_enable == IPACM_L2TP_E2E)
			{
#ifdef IPA_L2TP_TUNNEL_UDP
				if (ipa_if_cate == ODU_IF)
					add_l2tp_udp_dflt_flt_rules(l2tp_udp_dflt_flt_rule_hdl);
#endif
			}
#endif
		}
		num_dft_rt_v6++;
		IPACM_LOG(IPACM_LOG_INFO, "Successfully installed IPV6 rt rules and flt rules for %s with address 0x%x:%x:%x:%x."
				" num_dft_rt_v6: %d\n", dev_name, data->ipv6_addr[0], data->ipv6_addr[1],
				data->ipv6_addr[2], data->ipv6_addr[3], num_dft_rt_v6);
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "finish route/filter rule ip-type: %d, res(%d)\n", data->iptype, res);
	/*to handle if we have missed new route events before creation
	  of physical interface in case there is ETH WAN VLAN iface*/
	ipa_nl_send_getroute(data->iptype, dev_name);

	/* TODO: get default MTU here instead of using 1500 */

fail:
	free(rt_rule);
	return res;
}

/* configure private subnet filter rules*/
int IPACM_Lan::handle_private_subnet(ipa_ip_type iptype)
{
	struct ipa_flt_rule_add flt_rule_entry;
	int i;
	int j = 0;
	int idx = 0;

	ipa_ioc_add_flt_rule *m_pFilteringTable;

	IPACM_LOG(IPACM_LOG_DEBUG, "lan->handle_private_subnet(); set route/filter rule \n");

	if (rx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "No rx properties registered for iface %s\n", dev_name);
		return IPACM_SUCCESS;
	}

	for (j = 0; j < rx_prop->num_rx_props / 2 && j < IPA_MAX_NUM_PROPS; j++)
	{
		idx = j * 2;
		IPACM_LOG(IPACM_LOG_DEBUG, "Install rules at idx %d\n", idx);

		if (iptype == IPA_IP_v4)
		{

			m_pFilteringTable = (struct ipa_ioc_add_flt_rule *)
				calloc(1,
					   sizeof(struct ipa_ioc_add_flt_rule) +
					   (IPACM_Iface::ipacmcfg->ipa_num_private_subnet) * sizeof(struct ipa_flt_rule_add)
					  );
			if (!m_pFilteringTable)
			{
				IPACM_LOG(IPACM_LOG_ERR, "Error Locate ipa_flt_rule_add memory...\n");
				return IPACM_FAILURE;
			}
			m_pFilteringTable->commit = 1;
			m_pFilteringTable->ep = rx_prop->rx[idx].src_pipe;
			m_pFilteringTable->global = false;
			m_pFilteringTable->ip = IPA_IP_v4;
			m_pFilteringTable->num_rules = (uint8_t)IPACM_Iface::ipacmcfg->ipa_num_private_subnet;

			for (i = 0; i < (IPACM_Iface::ipacmcfg->ipa_num_private_subnet); i++)
			{
				memset(&flt_rule_entry, 0, sizeof(struct ipa_flt_rule_add));
				flt_rule_entry.at_rear = true;
				flt_rule_entry.rule.retain_hdr = 1;
				flt_rule_entry.flt_rule_hdl = -1;
				flt_rule_entry.status = -1;
				if (ipa_if_cate == ODU_IF && IPACM_Iface::ipacmcfg->ipacm_l2tp_enable)
				{
					flt_rule_entry.rule.action = IPA_PASS_TO_EXCEPTION;
				}
				else
				{
					flt_rule_entry.rule.action = IPA_PASS_TO_ROUTING;
					/* Support private subnet feature including guest-AP can't talk to primary AP etc */
					flt_rule_entry.rule.rt_tbl_hdl = IPACM_Iface::ipacmcfg->rt_tbl_default_v4.hdl;
					IPACM_LOG(IPACM_LOG_DEBUG, " private filter rule use table: %s\n",IPACM_Iface::ipacmcfg->rt_tbl_default_v4.name);
				}
#ifdef FEATURE_IPA_V3
				flt_rule_entry.rule.hashable = true;
#endif

				memcpy(&flt_rule_entry.rule.attrib,
					   &rx_prop->rx[idx].attrib,
					   sizeof(flt_rule_entry.rule.attrib));
				flt_rule_entry.rule.attrib.attrib_mask |= IPA_FLT_DST_ADDR;
				flt_rule_entry.rule.attrib.u.v4.dst_addr_mask = IPACM_Iface::ipacmcfg->private_subnet_table[i].subnet_mask;
				flt_rule_entry.rule.attrib.u.v4.dst_addr = IPACM_Iface::ipacmcfg->private_subnet_table[i].subnet_addr;
				memcpy(&(m_pFilteringTable->rules[i]), &flt_rule_entry, sizeof(struct ipa_flt_rule_add));
				IPACM_LOG(IPACM_LOG_DEBUG, "Loop %d\n", i);
			}
			if (false == m_filtering.AddFilteringRule(m_pFilteringTable))
			{
				IPACM_LOG(IPACM_LOG_ERR, "Error Adding RuleTable(0) to Filtering, aborting...\n");
				free(m_pFilteringTable);
				return IPACM_FAILURE;
			}
			IPACM_Iface::ipacmcfg->increaseFltRuleCount(rx_prop->rx[idx].src_pipe, IPA_IP_v4, IPACM_Iface::ipacmcfg->ipa_num_private_subnet);

			/* copy filter rule hdls */
			for (i = 0; i < IPACM_Iface::ipacmcfg->ipa_num_private_subnet; i++)
			{
				private_fl_rule_hdl[j][i] = m_pFilteringTable->rules[i].flt_rule_hdl;
				IPACM_LOG(IPACM_LOG_DEBUG, "Adding filter hdl:(0x%x)\n", private_fl_rule_hdl[j][i]);
			}
			free(m_pFilteringTable);

			/* add MTU rule if WAN is up and rule hasnt been added */
			if (IPACM_Wan::isWanUP(ipa_if_num) && private_fl_rule_hdl[j][IPACM_Iface::ipacmcfg->ipa_num_private_subnet])
				add_mtu_rule_v4_default_pdn(j);
		} else
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "No private subnet rules for ipv6 iface %s\n", dev_name);
		}
	}
	return IPACM_SUCCESS;
}

#ifdef FEATURE_VLAN_MPDN
int IPACM_Lan::add_vlan_private_subnet(ipacm_bridge *bridge)
{
	int i;
	struct ipa_flt_rule_add flt_rule_entry;
	ipa_ioc_add_flt_rule *m_pFilteringTable;
	ipacm_event_data_fid *data_fid;
	ipacm_cmd_q_data evt_data;

	if(rx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_INFO, "No rx properties registered for iface %s\n", dev_name);
		return IPACM_SUCCESS;
	}

	if(bridge == NULL)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "bridge info is invalid\n");
		return IPACM_FAILURE;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "(%s) handle_vlan_private_subnet (0x%X & 0x%X)\n",
		bridge->bridge_name,
		bridge->bridge_netmask,
		bridge->bridge_ipv4_addr);

	/* checking bridge_ipv4_addr should be enough */
	if((bridge->bridge_netmask == 0) && ((bridge->bridge_ipv4_addr & bridge->bridge_netmask) == 0))
	{
		IPACM_LOG(IPACM_LOG_ERR, "Invalid subnet or Mask: 0x%X\n", bridge->bridge_ipv4_addr & bridge->bridge_netmask);
		return IPACM_FAILURE;
	}

	for(i = 0; i < IPACM_Iface::ipacmcfg->ipa_num_private_subnet; i++)
	{
		if((IPACM_Iface::ipacmcfg->private_subnet_table[i].subnet_mask &
			IPACM_Iface::ipacmcfg->private_subnet_table[i].subnet_addr) ==
			(bridge->bridge_netmask & bridge->bridge_ipv4_addr))
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "(%s) private subnet was already added for (0x%X & 0x%X)\n",
				bridge->bridge_name,
				IPACM_Iface::ipacmcfg->private_subnet_table[i].subnet_mask,
				IPACM_Iface::ipacmcfg->private_subnet_table[i].subnet_addr);
			return IPACM_SUCCESS;
		}
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "current num private subnets %d\n", IPACM_Iface::ipacmcfg->ipa_num_private_subnet);

	if(IPACM_Iface::ipacmcfg->ipa_num_private_subnet >= IPA_MAX_PRIVATE_SUBNET_ENTRIES)
	{
		IPACM_LOG(IPACM_LOG_ERR, "IPACM private subnet_addr overflow, total entry(%d) existing:\n", IPACM_Iface::ipacmcfg->ipa_num_private_subnet);
		for(i = 0; i < IPACM_Iface::ipacmcfg->ipa_num_private_subnet; i++)
		{
			IPACM_LOG(IPACM_LOG_ERR, "0x%X\n", IPACM_Iface::ipacmcfg->private_subnet_table[i].subnet_addr);
		}
		IPACM_LOG(IPACM_LOG_INFO, "not adding: 0x%X\n", bridge->bridge_ipv4_addr & bridge->bridge_netmask);
		return IPACM_FAILURE;
	}

	IPACM_Iface::ipacmcfg->private_subnet_table[IPACM_Iface::ipacmcfg->ipa_num_private_subnet].subnet_mask = bridge->bridge_netmask;
	IPACM_Iface::ipacmcfg->private_subnet_table[IPACM_Iface::ipacmcfg->ipa_num_private_subnet].subnet_addr = bridge->bridge_ipv4_addr & bridge->bridge_netmask;
	IPACM_Iface::ipacmcfg->ipa_num_private_subnet++;

	/* notify other ifaces about this subnet */
	data_fid = (ipacm_event_data_fid *)malloc(sizeof(ipacm_event_data_fid));
	if(data_fid == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "unable to allocate memory for event data_fid\n");
		return IPACM_FAILURE;
	}
	data_fid->if_index = ipa_if_num; // already ipa index, not fid index
	evt_data.event = IPA_PRIVATE_SUBNET_CHANGE_EVENT;
	evt_data.evt_data = data_fid;

	/* Insert IPA_PRIVATE_SUBNET_CHANGE_EVENT to command queue */
	IPACM_EvtDispatcher::PostEvt(&evt_data);

	return IPACM_SUCCESS;
}
#endif

int IPACM_Lan::handle_backhaul_switch_vlan_mode(bool to_sta)
{
	int xlat_pdn_ctx_id;
	if(to_sta)
	{
		/* remove modem UL rules and notify */
		if(is_any_mux_up(IPA_IP_v4))
		{
			IPACM_LOG(IPACM_LOG_INFO, "backhaul switch to STA and VLAN PDN up, delete modem ul rules (v4)\n");
			del_ul_flt_rules(IPA_IP_v4);
			for(int i = 0; i < IPA_MAX_NUM_HW_PDNS; i++)
			{
				if(v4_mux_up[i].mux_id)
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "mux %d up, notify modem we deleted v4 flt rules in STA mode\n", v4_mux_up[i].mux_id);
					notify_flt_removed(v4_mux_up[i].mux_id);
				}
				xlat_pdn_ctx_id = get_pdn_xlat_ctx(v4_mux_up[i].mux_id, 0);
				if (xlat_pdn_ctx_id != -1)
				{
					delete_mdpn_ul_xlat_filter_rule(v4_mux_up[i].mux_id);
					remove_pdn_xlat_ctx(v4_mux_up[i].mux_id);
				}
			}
		}
		if(is_any_mux_up(IPA_IP_v6))
		{
			IPACM_LOG(IPACM_LOG_INFO, "backhaul switch to STA and VLAN PDN up, delete modem ul rules (v6)\n");
			del_ul_flt_rules(IPA_IP_v6);

			for(int i = 0; i < IPA_MAX_NUM_HW_PDNS; i++)
			{
				if(v6_mux_up[i].mux_id)
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "mux %d up, notify modem we deleted v6 flt rules in STA mode\n", v6_mux_up[i].mux_id);
					notify_flt_removed(v6_mux_up[i].mux_id);
				}
			}
		}
		is_vlan_offload_disabled = true;
	}
	else
	{
		ipacm_event_vlan_pdn data;

		if(!is_vlan_offload_disabled)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "not a backhaul switch, return\n");
			return IPACM_SUCCESS;
		}
		/* restore modem ul rules */
		if(is_any_mux_up(IPA_IP_v4))
		{
			IPACM_LOG(IPACM_LOG_INFO, "backhaul switch to LTE and VLAN PDN up, restore modem ul rules (v4)\n");
			for(int i = 0; i < IPA_MAX_NUM_HW_PDNS; i++)
			{
				data.iptype = IPA_IP_v4;
				if(v4_mux_up[i].mux_id)
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "mux %d up, restore v4 VLAN PDN on transition to LTE\n", v4_mux_up[i].mux_id);
					data.mux_id = v4_mux_up[i].mux_id;
					if (IPACM_Wan::is_xlat_by_vid(v4_mux_up[i].mux_id))
						data.is_xlat = true;
					handle_vlan_pdn_up(&data, false);
				}
			}
		}
		if(is_any_mux_up(IPA_IP_v6))
		{
			IPACM_LOG(IPACM_LOG_INFO, "backhaul switch to LTE and VLAN PDN up, restore modem ul rules (v6)\n");
			for(int i = 0; i < IPA_MAX_NUM_HW_PDNS; i++)
			{
				data.iptype = IPA_IP_v6;
				if(v6_mux_up[i].mux_id)
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "mux %d up, restore v6 VLAN PDN on transition to LTE\n", v6_mux_up[i].mux_id);
					data.mux_id = v6_mux_up[i].mux_id;
					handle_vlan_pdn_up(&data, false);
				}
			}
		}
	}

return IPACM_SUCCESS;
}

/* for STA mode wan up:  configure filter rule for wan_up event*/
int IPACM_Lan::handle_wan_up(ipa_ip_type ip_type, uint16_t vlan_id)
{
	struct ipa_flt_rule_add flt_rule_entry;
	int len = 0, i = 0, j, idx = 0;
	bool vlan_set = false;
	ipa_bridge_vlan_mapping_info mapping_info;
	uint32_t v6_prefix[2] = {0};

	IPACM_LOG(IPACM_LOG_DEBUG, "set WAN interface as default filter rule\n");

	if (rx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_INFO, "No rx properties registered for iface %s\n", dev_name);
		return IPACM_SUCCESS;
	}

	for (j = 0; j < rx_prop->num_rx_props / 2 && j < IPA_MAX_NUM_PROPS; j++)
	{
		idx = j * 2;
		IPACM_LOG(IPACM_LOG_DEBUG, "Install rules at idx %d\n", idx);

		if (ip_type == IPA_IP_v4)
		{
			ipa_ioc_add_flt_rule_after *m_pFilteringTable;

#ifdef FEATURE_VLAN_MPDN
			if (IPACM_Iface::ipacmcfg->ipacm_mpdn_enable)
				/* add MTU rules for ipv4 */
				modify_private_subnet();
			else add_mtu_rule_v4_default_pdn(j);

			/* MTU might have changed. Need to update ipv6 MTU rule if up */
			if (IPACM_Wan::isWanUP_V6(ipa_if_num) || IPACM_Wan::isVlanWanUP_V6()) modify_ipv6_prefix_flt_rule();

			if (vlan_id > 0)
			{
				for (i = 0; i < IPA_MAX_NUM_OFFLOAD_VLANS; i++)
				{
					if (vlan_sta_info[i].v4_flt_hdl && vlan_sta_info[i].vlan_id == vlan_id)
					{
						IPACM_LOG(IPACM_LOG_DEBUG, "flt rule for vlan id : %d already installed\n", vlan_id);
						return IPACM_SUCCESS;
					}
				}
			}

#else
			add_mtu_rule_v4_default_pdn();

			if (IPACM_Wan::isWanUP_V6(ipa_if_num)) delete_ipv6_prefix_flt_rule();
			install_ipv6_prefix_flt_rule(IPACM_Wan::backhaul_ipv6_prefix);
#endif

		len = sizeof(struct ipa_ioc_add_flt_rule_after) + (1 * sizeof(struct ipa_flt_rule_add));
		m_pFilteringTable = (struct ipa_ioc_add_flt_rule_after *)calloc(1, len);
		if (m_pFilteringTable == NULL)
		{
			perror("Error Locate ipa_flt_rule_add memory...\n");
			IPACM_LOG(IPACM_LOG_ERR, "Error Locate ipa_flt_rule_add memory...\n");
			return IPACM_FAILURE;
		}

			m_pFilteringTable->commit = 1;
			m_pFilteringTable->ep = rx_prop->rx[idx].src_pipe;
			m_pFilteringTable->ip = IPA_IP_v4;
			m_pFilteringTable->num_rules = (uint8_t)1;
			m_pFilteringTable->add_after_hdl = private_fl_rule_hdl[j][num_wan_subnet_rules[j] - 1];

			IPACM_LOG(IPACM_LOG_DEBUG, "Retrieving routing handle for table: %s\n",
					   IPACM_Iface::ipacmcfg->rt_tbl_wan_v4.name);
			if (false == m_routing.GetRoutingTable(&IPACM_Iface::ipacmcfg->rt_tbl_wan_v4))
			{
				IPACM_LOG(IPACM_LOG_ERR, "m_routing.GetRoutingTable(&IPACM_Iface::ipacmcfg->rt_tbl_wan_v4=0x%p) Failed.\n",
						 &IPACM_Iface::ipacmcfg->rt_tbl_wan_v4);
				free(m_pFilteringTable);
				return IPACM_FAILURE;
			}
			IPACM_LOG(IPACM_LOG_DEBUG, "Routing handle for table: %d\n", IPACM_Iface::ipacmcfg->rt_tbl_wan_v4.hdl);


			memset(&flt_rule_entry, 0, sizeof(struct ipa_flt_rule_add));
			flt_rule_entry.at_rear = true;
			flt_rule_entry.flt_rule_hdl = -1;
			flt_rule_entry.status = -1;
			if (IPACM_Wan::isWan_Bridge_Mode())
			{
				flt_rule_entry.rule.action = IPA_PASS_TO_ROUTING;
			} else
			{
				flt_rule_entry.rule.action = IPA_PASS_TO_SRC_NAT;
			}
#ifdef FEATURE_IPA_V3
			flt_rule_entry.rule.hashable = false;
#endif
			flt_rule_entry.rule.rt_tbl_hdl = IPACM_Iface::ipacmcfg->rt_tbl_wan_v4.hdl;

			memcpy(&flt_rule_entry.rule.attrib,
						 &rx_prop->rx[idx].attrib,
						 sizeof(flt_rule_entry.rule.attrib));

			if(IPACM_Iface::ipacmcfg->check_l2tp_bridge_vlan_id(vlan_id))
			{
				mapping_info.vlan_id = vlan_id;
				if(IPACM_Iface::ipacmcfg->get_bridge_vlan_mapping(&mapping_info, true))
				{
					IPACM_LOG(IPACM_LOG_ERR, "No Mapping found for vlan_id: %d\n", vlan_id);
					free(m_pFilteringTable);
					return IPACM_FAILURE;
				}
				flt_rule_entry.rule.attrib.attrib_mask |= IPA_FLT_SRC_ADDR;
				flt_rule_entry.rule.attrib.u.v4.src_addr_mask = mapping_info.subnet_mask;
				flt_rule_entry.rule.attrib.u.v4.src_addr = mapping_info.bridge_ipv4 & mapping_info.subnet_mask;
			}
			else
			{
				flt_rule_entry.rule.attrib.attrib_mask |= IPA_FLT_DST_ADDR;
#ifdef FEATURE_VLAN_MPDN
				if ((vlan_id > 0) && !IPACM_Iface::ipacmcfg->is_dummy_VID(vlan_id))
				{
					flt_rule_entry.rule.attrib.attrib_mask |= IPA_FLT_VLAN_ID;
					flt_rule_entry.rule.attrib.vlan_id = vlan_id;
					for(i = 0; i < IPA_MAX_NUM_HW_PDNS; i++)
					{
						if (!lan_vlan_id[i])
						{
							lan_vlan_id[i] = flt_rule_entry.rule.attrib.vlan_id;
							break;
						}
					}
					IPACM_LOG(IPACM_LOG_DEBUG, "flt_rule_entry.rule.attrib.vlan_id: %d is configured\n", flt_rule_entry.rule.attrib.vlan_id);
				}
#endif
				flt_rule_entry.rule.attrib.u.v4.dst_addr_mask = 0x0;
				flt_rule_entry.rule.attrib.u.v4.dst_addr = 0x0;
			}
			memcpy(&m_pFilteringTable->rules[0], &flt_rule_entry, sizeof(flt_rule_entry));
			if (false == m_filtering.AddFilteringRuleAfter(m_pFilteringTable))
			{
				IPACM_LOG(IPACM_LOG_ERR, "Error Adding RuleTable(0) to Filtering, aborting...\n");
				free(m_pFilteringTable);
				return IPACM_FAILURE;
			} else
			{
				IPACM_Iface::ipacmcfg->increaseFltRuleCount(rx_prop->rx[idx].src_pipe, IPA_IP_v4, 1);
				IPACM_LOG(IPACM_LOG_DEBUG, "flt rule hdl0=0x%x, status=0x%x\n",
								 m_pFilteringTable->rules[0].flt_rule_hdl,
								 m_pFilteringTable->rules[0].status);
			}

			/* find available spot to save filter handle */
			if (vlan_id > 0)
			{
				for(i = 0; i < IPA_MAX_NUM_OFFLOAD_VLANS; i++)
				{
					if(vlan_sta_info[i].vlan_id >0 && vlan_id == vlan_sta_info[i].vlan_id)
					{
						vlan_sta_info[i].v4_flt_hdl = m_pFilteringTable->rules[0].flt_rule_hdl;
						vlan_set = true; 
						break;
					}
				}
			}
		
			if(!vlan_set)
			{
				for(i = 0; i < IPA_MAX_NUM_OFFLOAD_VLANS; i++)
				{
					if(!vlan_sta_info[i].v4_flt_hdl && !vlan_sta_info[i].v6_flt_hdl)
					{
						vlan_sta_info[i].v4_flt_hdl = m_pFilteringTable->rules[0].flt_rule_hdl;
						if(vlan_id > 0)
							vlan_sta_info[i].vlan_id = vlan_id;
						break;
					}
				}
			}
			free(m_pFilteringTable);
		}
		else if(ip_type == IPA_IP_v6)
		{
			ipa_ioc_add_flt_rule_after *m_pFilteringTable;
#ifdef FEATURE_VLAN_MPDN
			/* add ipv6_mtu rule */
			modify_ipv6_prefix_flt_rule();

			/* MTU might have changed. Need to update ipv4 MTU rule if up */
			if (IPACM_Wan::isWanUP(ipa_if_num) || IPACM_Wan::isVlanWanUP()) modify_private_subnet();

			if (vlan_id > 0)
			{
				for (i = 0; i < IPA_MAX_NUM_OFFLOAD_VLANS; i++)
				{
					if (vlan_sta_info[i].v6_flt_hdl && vlan_sta_info[i].vlan_id == vlan_id)
					{
						IPACM_LOG(IPACM_LOG_DEBUG, "flt rule for vlan id : %d already installed\n", vlan_id);
						return IPACM_SUCCESS;
					}
				}
			}
#else
			install_ipv6_prefix_flt_rule(IPACM_Wan::backhaul_ipv6_prefix);
			if (IPACM_Wan::isWanUP(ipa_if_num)) add_mtu_rule_v4_default_pdn(j);
#endif
#ifndef FEATURE_IPV6_NAT
			if (IPACM_Iface::ipacmcfg->ipv6_nat_enable)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "IPV6 NAT is enabled. Don't install v6 rules\n");
				return IPACM_SUCCESS;
			}
#endif
			/* add default v6 filter rule */
			m_pFilteringTable = (struct ipa_ioc_add_flt_rule_after *)
				calloc(1, sizeof(struct ipa_ioc_add_flt_rule_after) +
					   1 * sizeof(struct ipa_flt_rule_add));

			if (!m_pFilteringTable)
			{
				perror("Error Locate ipa_flt_rule_add memory...\n");
				IPACM_LOG(IPACM_LOG_ERR, "Error Locate ipa_flt_rule_add memory...\n");
				return IPACM_FAILURE;
			}

			m_pFilteringTable->commit = 1;
			m_pFilteringTable->ep = rx_prop->rx[idx].src_pipe;
			m_pFilteringTable->ip = IPA_IP_v6;
			m_pFilteringTable->num_rules = (uint8_t)1;
			m_pFilteringTable->add_after_hdl = ipv6_prefix_flt_rule_hdl[j][num_wan_prefix_rules[j] - 1];

			if (false == m_routing.GetRoutingTable(&IPACM_Iface::ipacmcfg->rt_tbl_v6))
			{
				IPACM_LOG(IPACM_LOG_ERR, "m_routing.GetRoutingTable(&IPACM_Iface::ipacmcfg->rt_tbl_v6=0x%p) Failed.\n", &IPACM_Iface::ipacmcfg->rt_tbl_v6);
				free(m_pFilteringTable);
				return IPACM_FAILURE;
			}

			memset(&flt_rule_entry, 0, sizeof(struct ipa_flt_rule_add));

			flt_rule_entry.at_rear = true;
			flt_rule_entry.flt_rule_hdl = -1;
			flt_rule_entry.status = -1;
#ifdef FEATURE_IPV6_NAT
			if (IPACM_Iface::ipacmcfg->ipv6_nat_enable)
			{
				/* construct 1st pass v6NAT flt-rule */
				add_ipv6_nat_ula_prefix_flt_rule();

				/* 2nd pass rule - go to RT block */
				flt_rule_entry.rule.action = IPA_PASS_TO_ROUTING;
			} else
#endif
			if (IPACM_Iface::ipacmcfg->IsIpv6CTEnabled() && !IPACM_Wan::isWan_Bridge_Mode())
			{
				flt_rule_entry.rule.action = IPA_PASS_TO_SRC_NAT;
			}
			else
			{
				flt_rule_entry.rule.action = IPA_PASS_TO_ROUTING;
			}

#ifdef FEATURE_IPA_V3
			flt_rule_entry.rule.hashable = false;
#endif
			flt_rule_entry.rule.rt_tbl_hdl = IPACM_Iface::ipacmcfg->rt_tbl_v6.hdl;

			memcpy(&flt_rule_entry.rule.attrib,
				   &rx_prop->rx[idx].attrib,
				   sizeof(flt_rule_entry.rule.attrib));

			if(IPACM_Iface::ipacmcfg->check_l2tp_bridge_vlan_id(vlan_id))
			{
				if(IPACM_Wan::GetV6PrefixByVid(vlan_id, v6_prefix))
				{
					IPACM_LOG(IPACM_LOG_ERR, "couldn't get v6 prefix for vid %d\n", vlan_id);
					free(m_pFilteringTable);
					return IPACM_FAILURE;
				}
				flt_rule_entry.rule.attrib.attrib_mask |= IPA_FLT_SRC_ADDR;
				flt_rule_entry.rule.attrib.u.v6.src_addr[0] = v6_prefix[0];
				flt_rule_entry.rule.attrib.u.v6.src_addr[1] = v6_prefix[1];
				flt_rule_entry.rule.attrib.u.v6.src_addr[2] = 0x0;
				flt_rule_entry.rule.attrib.u.v6.src_addr[3] = 0x0;
				flt_rule_entry.rule.attrib.u.v6.src_addr_mask[0] = 0xFFFFFFFF;
				flt_rule_entry.rule.attrib.u.v6.src_addr_mask[1] = 0xFFFFFFFF;
				flt_rule_entry.rule.attrib.u.v6.src_addr_mask[2] = 0x0;
				flt_rule_entry.rule.attrib.u.v6.src_addr_mask[3] = 0x0;
			}
			else
			{
				flt_rule_entry.rule.attrib.attrib_mask |= IPA_FLT_DST_ADDR;
#ifdef FEATURE_VLAN_MPDN
				if((vlan_id > 0) && !IPACM_Iface::ipacmcfg->is_dummy_VID(vlan_id))
				{
					flt_rule_entry.rule.attrib.attrib_mask |= IPA_FLT_VLAN_ID;
					flt_rule_entry.rule.attrib.vlan_id = vlan_id;
				}
#endif
				flt_rule_entry.rule.attrib.u.v6.dst_addr_mask[0] = 0x00000000;
				flt_rule_entry.rule.attrib.u.v6.dst_addr_mask[1] = 0x00000000;
				flt_rule_entry.rule.attrib.u.v6.dst_addr_mask[2] = 0x00000000;
				flt_rule_entry.rule.attrib.u.v6.dst_addr_mask[3] = 0x00000000;
				flt_rule_entry.rule.attrib.u.v6.dst_addr[0] = 0X00000000;
				flt_rule_entry.rule.attrib.u.v6.dst_addr[1] = 0x00000000;
				flt_rule_entry.rule.attrib.u.v6.dst_addr[2] = 0x00000000;
				flt_rule_entry.rule.attrib.u.v6.dst_addr[3] = 0X00000000;
			}
			memcpy(&(m_pFilteringTable->rules[0]), &flt_rule_entry, sizeof(struct ipa_flt_rule_add));
			if (false == m_filtering.AddFilteringRuleAfter(m_pFilteringTable))
			{
				IPACM_LOG(IPACM_LOG_ERR, "Error Adding Filtering rule, aborting...\n");
				free(m_pFilteringTable);
				return IPACM_FAILURE;
			}
			else
			{
				IPACM_Iface::ipacmcfg->increaseFltRuleCount(rx_prop->rx[idx].src_pipe, IPA_IP_v6, 1);
				IPACM_LOG(IPACM_LOG_DEBUG, "flt rule hdl0=0x%x, status=0x%x\n", m_pFilteringTable->rules[0].flt_rule_hdl, m_pFilteringTable->rules[0].status);
			}

			/* find available spot to save filter handle */
			if (vlan_id > 0)
			{
				for(i = 0; i < IPA_MAX_NUM_OFFLOAD_VLANS; i++)
				{
					if(vlan_sta_info[i].vlan_id >0 && vlan_id == vlan_sta_info[i].vlan_id)
					{
						vlan_sta_info[i].v6_flt_hdl = m_pFilteringTable->rules[0].flt_rule_hdl;
						vlan_set = true;
						break;
					}
				}
			}

			if(!vlan_set)
			{
				for(i = 0; i < IPA_MAX_NUM_OFFLOAD_VLANS; i++)
				{
					if(!vlan_sta_info[i].v4_flt_hdl && !vlan_sta_info[i].v6_flt_hdl)
					{
						vlan_sta_info[i].v6_flt_hdl = m_pFilteringTable->rules[0].flt_rule_hdl;
						if(vlan_id > 0)
							vlan_sta_info[i].vlan_id = vlan_id;
						break;
					}
				}
			}

			free(m_pFilteringTable);
		}
	}

	return IPACM_SUCCESS;
}

int IPACM_Lan::handle_wan_up_ex(ipacm_ext_prop *ext_prop, ipa_ip_type iptype, uint8_t xlat_mux_id)
{
	int fd, ret = IPACM_SUCCESS, cnt;
	IPACM_Config* ipacm_config = IPACM_Iface::ipacmcfg;
	struct ipa_ioc_write_qmapid mux;
	int i=0;
	bool notif_only = false;

	if(rx_prop != NULL)
	{
		/* give mux ID of the default PDN to IPA-driver for WLAN/LAN pkts */
		fd = open(IPA_DEVICE_NAME, O_RDWR);
		if (0 == fd)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Failed opening %s.\n", IPA_DEVICE_NAME);
			return IPACM_FAILURE;
		}

		mux.qmap_id = ipacm_config->GetQmapId();
		for(cnt=0; cnt<rx_prop->num_rx_props; cnt++)
		{
			mux.client = rx_prop->rx[cnt].src_pipe;
			ret = ioctl(fd, IPA_IOC_WRITE_QMAPID, &mux);
			if (ret)
			{
				IPACM_LOG(IPACM_LOG_ERR, "Failed to write mux id %d\n", mux.qmap_id);
				close(fd);
				return IPACM_FAILURE;
			}
		}
		close(fd);
	}

#ifdef FEATURE_IPACM_PER_CLIENT_STATS
	/* Install filter rules for the client. */
	if (IPACM_Iface::ipacmcfg->ipacm_lan_stats_enable == true)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "feature enabled, enabling per-client stats\n");
		if (enable_per_client_stats(&IPACM_Iface::ipacmcfg->ipacm_lan_stats_enable))
		{
			IPACM_LOG(IPACM_LOG_ERR, "Failed to enable per client stats %d\n", IPACM_Iface::ipacmcfg->ipacm_lan_stats_enable);
			return IPACM_FAILURE;
		}
	}
#endif

	/* check only add static UL filter rule once */
	if(iptype == IPA_IP_v6)
	{
#ifdef FEATURE_VLAN_MPDN
		/* add ipv6_mtu rule */
		modify_ipv6_prefix_flt_rule();

		if (IPACM_Wan::isWanUP(ipa_if_num) || IPACM_Wan::isVlanWanUP())
			modify_private_subnet();
#else
		install_ipv6_prefix_flt_rule(IPACM_Wan::backhaul_ipv6_prefix);

		/* MTU might have changed. Need to update ipv4 MTU rule if up */
		if (IPACM_Wan::isWanUP(ipa_if_num))
			add_mtu_rule_v4_default_pdn(0);
#endif

		if(num_dft_rt_v6 == 1 && modem_ul_v6_set[0] == FALSE)
		{
			IPACM_LOG(IPACM_LOG_INFO, "IPA_IP_v6 num_dft_rt_v6 %d xlat_mux_id: %d "
					"modem_ul_v6_set: %d\n", num_dft_rt_v6,
					xlat_mux_id, modem_ul_v6_set);
#ifdef FEATURE_L2TP
			if((IPACM_Iface::ipacmcfg->ipacm_l2tp_enable == IPACM_L2TP_E2E) &&
				ipa_if_cate == ODU_IF && !IPACM_Iface::ipacmcfg->ipacm_mpdn_enable)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "not installing modem UL IPv6 rules in L2TP E2E use case.\n");
				return IPACM_SUCCESS;
			}
#endif
			if (IPACM_Iface::ipacmcfg->ipv6_nat_enable)
			{
#ifdef FEATURE_IPV6_NAT
				add_ipv6_nat_ula_prefix_flt_rule();
#else
				IPACM_LOG(IPACM_LOG_DEBUG, "IPV6 NAT is enabled. Don't install v6 rules\n");
				return IPACM_SUCCESS;
#endif
			}
#ifdef FEATURE_VLAN_MPDN
			notif_only = false;
			ret = handle_uplink_filter_rule(ext_prop, iptype, xlat_mux_id, false, true);
#else
			ret = handle_uplink_filter_rule(ext_prop, iptype, xlat_mux_id);
#endif
			if (num_wan_ul_fl_rule_v6[0] != 0)
			{
				modem_ul_v6_set[0] = true;
				if (IPACM_Iface::ipacmcfg->ipacm_qos_enable)
				{
					modem_ul_v6_set[1] = true;
					modem_ul_v6_set[2] = true;
					modem_ul_v6_set[3] = true;
					modem_ul_v6_set[4] = true;
				}
			}
			else {
				IPACM_LOG(IPACM_LOG_ERR, "ERROR: Modem UL v6 rules installation failed. error: %d \n", ret);
				goto fail;
			}
		}
#ifdef FEATURE_VLAN_MPDN
		else
		{
			notif_only = true;
			ret = handle_uplink_filter_rule(ext_prop, iptype, xlat_mux_id, true, true);
			if (num_wan_ul_fl_rule_v6 == 0) {
				IPACM_LOG(IPACM_LOG_ERR, "Modem UL v6 rules not installed, error: %d \n",ret);
				goto fail;
			}
		}
#endif
	}
	else if(iptype == IPA_IP_v4)
	{
#ifdef FEATURE_VLAN_MPDN
		if(IPACM_Iface::ipacmcfg->ipacm_mpdn_enable)
		/* add MTU rules for ipv4 */
			modify_private_subnet();
		else
			add_mtu_rule_v4_default_pdn(0);
		/* MTU might have changed. Need to update ipv6 MTU rule if up */
		if (IPACM_Wan::isWanUP_V6(ipa_if_num))
			modify_ipv6_prefix_flt_rule();
#else
		add_mtu_rule_v4_default_pdn(0);
		/* MTU might have changed. Need to update ipv6 MTU rule if up */
		if (IPACM_Wan::isWanUP_V6(ipa_if_num))
		{
			delete_ipv6_prefix_flt_rule();
			install_ipv6_prefix_flt_rule(IPACM_Wan::backhaul_ipv6_prefix);
		}
#endif
		if(modem_ul_v4_set[0] == false)
		{
			IPACM_LOG(IPACM_LOG_INFO, "IPA_IP_v4 xlat_mux_id: %d, modem_ul_v4_set %d\n", xlat_mux_id, modem_ul_v4_set);
#ifdef FEATURE_VLAN_MPDN
			/* for v4, always install the rules like before */
			notif_only = false;
			ret = handle_uplink_filter_rule(ext_prop, iptype, xlat_mux_id, false, true);
#else
			ret = handle_uplink_filter_rule(ext_prop, iptype, xlat_mux_id);
#endif
			if (num_wan_ul_fl_rule_v4[0] != 0)
			{
				modem_ul_v4_set[0] = true;
				if (IPACM_Iface::ipacmcfg->ipacm_qos_enable)
				{
					modem_ul_v4_set[1] = true;
					modem_ul_v4_set[2] = true;
					modem_ul_v4_set[3] = true;
					modem_ul_v4_set[4] = true;
				}
			}
			else {
				IPACM_LOG(IPACM_LOG_ERR, "Modem UL v4 rules not installed, error: %d \n",ret);
				goto fail;
			}
		}
#ifdef FEATURE_VLAN_MPDN
		else
		{
			/* for v4, always install the rules like before */
			notif_only = false;
			ret = handle_uplink_filter_rule(ext_prop, iptype, xlat_mux_id, true	, true);
			if (num_wan_ul_fl_rule_v4 == 0) {
				IPACM_LOG(IPACM_LOG_ERR, "Modem UL v4 rules not installed, error: %d \n",ret);
				goto fail;
			}
		}
#endif
	}
	else
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "ip-type: %d modem_ul_v4_set: %d, modem_ul_v6_set %d\n",
			iptype, modem_ul_v4_set[0], modem_ul_v6_set[0]);
	}

#ifdef FEATURE_IPACM_PER_CLIENT_STATS
	/* Install filter rules for the client. */
	if (!notif_only && IPACM_Iface::ipacmcfg->ipacm_lan_stats_enable == true)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "xlat_mux_id: %d, iptype %d\n", xlat_mux_id, iptype);
		ret = install_uplink_filter_rule(ext_prop, iptype, xlat_mux_id);
	}
	else if (notif_only == true)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "UL filtering rules already installed for %s, only sent notification for modem (mux %d)\n",
						dev_name, xlat_mux_id);
		ret = IPACM_SUCCESS;
	}
#endif
fail:
	return ret;
}

/* handle ETH client initial, construct full headers (tx property) */
int IPACM_Lan::handle_eth_hdr_init(uint8_t *mac_addr, ipacm_bridge *bridge, uint16_t vlan_id, bool isVlan, uint8_t priority, bool is_ula_ipv6_addr)
{
	int res = IPACM_SUCCESS, len = 0;
	char index[ETH_IFACE_INDEX_LEN];
	struct ipa_ioc_copy_hdr sCopyHeader;
	struct ipa_ioc_add_hdr *pHeaderDescriptor = NULL;
	uint32_t cnt, idx;
	int clnt_indx = 0;
	uint8_t *mac_address = NULL;
#ifdef FEATURE_IPACM_PER_CLIENT_STATS
	struct wan_ioctl_lan_client_info *client_info = NULL;
	ipacm_ext_prop* ext_prop = NULL;
	int max_clients = (IPACM_Iface::ipacmcfg->ipacm_lan_stats_enable) ? IPA_MAX_NUM_HW_PATH_CLIENTS:
		IPA_MAX_NUM_ETH_CLIENTS;
#else
	int max_clients = IPA_MAX_NUM_ETH_CLIENTS;
#endif
#ifdef FEATURE_VLAN_MPDN
	uint16_t vlan_tci;
	uint32_t v6_prefix[2];
	if(IPACM_Iface::ipacmcfg->ipacm_mpdn_enable)
		max_clients = IPA_MAX_NUM_VLAN_CLIENTS;
	if(isVlan)
	{
		clnt_indx = get_eth_client_index(mac_addr, vlan_id);
	}
	else
#endif
	{
		clnt_indx = get_eth_client_index(mac_addr);
	}

	if (clnt_indx != IPACM_INVALID_INDEX)
	{
		IPACM_LOG(IPACM_LOG_DEBUG,"eth client is found/attached already with index %d \n", clnt_indx);
		return IPACM_FAILURE;
	}

	/* add header to IPA */
	if (num_eth_client >= max_clients)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Reached maximum number(%d) of eth clients\n", max_clients);
		return IPACM_FAILURE;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "ETH client number: %d\n", num_eth_client);
	memset(get_client_memptr(eth_client, num_eth_client), 0, sizeof(ipa_eth_client));
	memcpy(get_client_memptr(eth_client, num_eth_client)->mac,
				 mac_addr,
				 IPA_MAC_ADDR_SIZE);
#ifdef FEATURE_VLAN_MPDN
	if (isVlan)
	{
		get_client_memptr(eth_client, num_eth_client)->vlan_id = vlan_id;
		/* Handle case when ETH toggle after VLAN-PDN up */
		if(IPACM_Wan::GetV6PrefixByVid(vlan_id, v6_prefix))
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Couldn't get prefix for vid: %d\n", vlan_id);
			memset(get_client_memptr(eth_client, num_eth_client)->client_backhaul_prefix, 0, 2 * sizeof(uint32_t));
		}
		else
		{
			get_client_memptr(eth_client, num_eth_client)->client_backhaul_prefix[0] = v6_prefix[0];
			get_client_memptr(eth_client, num_eth_client)->client_backhaul_prefix[1] = v6_prefix[1];
		}
	}
#endif
	IPACM_LOG(IPACM_LOG_DEBUG, "Received Client MAC %02x:%02x:%02x:%02x:%02x:%02x\n",
					 mac_addr[0], mac_addr[1], mac_addr[2],
					 mac_addr[3], mac_addr[4], mac_addr[5]);

	IPACM_LOG(IPACM_LOG_DEBUG, "stored MAC %02x:%02x:%02x:%02x:%02x:%02x\n",
					 get_client_memptr(eth_client, num_eth_client)->mac[0],
					 get_client_memptr(eth_client, num_eth_client)->mac[1],
					 get_client_memptr(eth_client, num_eth_client)->mac[2],
					 get_client_memptr(eth_client, num_eth_client)->mac[3],
					 get_client_memptr(eth_client, num_eth_client)->mac[4],
					 get_client_memptr(eth_client, num_eth_client)->mac[5]);
#ifdef FEATURE_VLAN_MPDN
#ifdef IPA_VLAN_PRIORITY
	IPACM_LOG(IPACM_LOG_DEBUG, "isvlan %d, vlan_id %d priority %d\n", isVlan, vlan_id, priority);
#else
	IPACM_LOG(IPACM_LOG_DEBUG, "isvlan %d, vlan_id %d\n", isVlan, vlan_id);
#endif
#endif

	/* add header to IPA */
	if(tx_prop != NULL)
	{

#ifdef FEATURE_VLAN_MPDN
		if(IPACM_Iface::ipacmcfg->ipacm_mpdn_enable)
		{
			if(isVlan && !bridge && !is_ula_ipv6_addr)
			{
				IPACM_LOG(IPACM_LOG_ERR, "vlan with NULL bridge\n");
				return IPACM_FAILURE;
			}
		}
#endif

		len = sizeof(struct ipa_ioc_add_hdr) + (1 * sizeof(struct ipa_hdr_add));
		pHeaderDescriptor = (struct ipa_ioc_add_hdr *)calloc(1, len);
		if (pHeaderDescriptor == NULL)
		{
			IPACM_LOG(IPACM_LOG_ERR, "calloc failed to allocate pHeaderDescriptor\n");
			return IPACM_FAILURE;
		}

		/* copy partial header for v4*/
		for (cnt=0; cnt<tx_prop->num_tx_props; cnt++)
		{
			if(tx_prop->tx[cnt].ip==IPA_IP_v4)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Got partial v4-header name from %d tx props\n", cnt);
				memset(&sCopyHeader, 0, sizeof(sCopyHeader));
				memcpy(sCopyHeader.name,
				tx_prop->tx[cnt].hdr_name,
				sizeof(sCopyHeader.name));

				IPACM_LOG(IPACM_LOG_DEBUG, "header name: %s in tx:%d\n", sCopyHeader.name,cnt);
				if (m_header.CopyHeader(&sCopyHeader) == false)
				{
					perror("ioctl copy header failed");
					IPACM_LOG(IPACM_LOG_ERR, "ioctl copy header failed\n");
					res = IPACM_FAILURE;
					goto fail;
				}

				IPACM_LOG(IPACM_LOG_DEBUG, "header length: %d, partial: %d\n", sCopyHeader.hdr_len, sCopyHeader.is_partial);
				IPACM_LOG(IPACM_LOG_DEBUG, "header eth2_ofst_valid: %d, eth2_ofst: %d\n", sCopyHeader.is_eth2_ofst_valid, sCopyHeader.eth2_ofst);
				if (sCopyHeader.hdr_len > IPA_HDR_MAX_SIZE)
				{
					IPACM_LOG(IPACM_LOG_ERR, "header oversize\n");
					res = IPACM_FAILURE;
					goto fail;
				}
				else
				{
					memcpy(pHeaderDescriptor->hdr[0].hdr,
					sCopyHeader.hdr,
					sCopyHeader.hdr_len);
				}

				/* copy client mac_addr to partial header */
				if (sCopyHeader.is_eth2_ofst_valid)
				{
					memcpy(&pHeaderDescriptor->hdr[0].hdr[sCopyHeader.eth2_ofst],
					mac_addr,
					IPA_MAC_ADDR_SIZE);
				}
				/* replace src mac to bridge mac_addr if any  */
#ifdef FEATURE_VLAN_MPDN
				/* 802.1Q header (comes after dst and src MAC)
				   --------------------------------------------
				   |    0   |    1   |     2    |    3        |
				   --------------------------------------------
				   |       TPID(2B)  |       TCI(2B)          |
				   --------------------------------------------
				   |                 |   PCP+|  VLAN ID(12b)  |
				   |                 |DEI(4b)|                |
				   --------------------------------------------
				*/
				if(isVlan)
				{
					vlan_tci =
						(*((uint16_t *)&(pHeaderDescriptor->hdr[0].hdr[sCopyHeader.eth2_ofst +
							2 * IPA_MAC_ADDR_SIZE +
							VLAN_TPID_SIZE])));
					vlan_tci = (vlan_tci & ~VLAN_VID_MASK) | (vlan_id & VLAN_VID_MASK);
#ifdef IPA_VLAN_PRIORITY
					/* update priority field */
					vlan_tci = (vlan_tci & ~VLAN_PRI_MASK) | ((priority <<13) & VLAN_PRI_MASK);
#endif
					/* change vlan_tci to HW format */
					vlan_tci = htons(vlan_tci);
					memcpy(&pHeaderDescriptor->hdr[0].hdr[sCopyHeader.eth2_ofst +
						2 * IPA_MAC_ADDR_SIZE +
						VLAN_TPID_SIZE],
						&vlan_tci,
						sizeof(vlan_tci));
					IPACM_LOG(IPACM_LOG_DEBUG, "v4: updated the vlan_tci, now 0x%X, vlan tag is 0x%X\n", vlan_tci,
						*((uint32_t *)&(pHeaderDescriptor->hdr[0].hdr[sCopyHeader.eth2_ofst +
							2 * IPA_MAC_ADDR_SIZE])));
				}

				/* VLAN case */
				if(bridge)
				{
					memcpy(&pHeaderDescriptor->hdr[0].hdr[sCopyHeader.eth2_ofst +
					IPA_MAC_ADDR_SIZE],
					bridge->bridge_mac,
					IPA_MAC_ADDR_SIZE);
					IPACM_LOG(IPACM_LOG_DEBUG, "device is in bridge mode (VLAN), MAC 0x[%X][%X][%X][%X][%X][%X]\n",
						bridge->bridge_mac[0],
						bridge->bridge_mac[1],
						bridge->bridge_mac[2],
						bridge->bridge_mac[3],
						bridge->bridge_mac[4],
						bridge->bridge_mac[5]);
				}
				/* non VLAN case */
				else
#endif

				if((IPACM_Iface::ipacmcfg->ipa_bridge_enable) && (IPACM_Iface::ipacmcfg->ipacm_mpdn_enable))
				{
					memcpy(&pHeaderDescriptor->hdr[0].hdr[sCopyHeader.eth2_ofst + IPA_MAC_ADDR_SIZE],
						IPACM_Iface::ipacmcfg->bridge_mac,
						IPA_MAC_ADDR_SIZE);
					IPACM_LOG(IPACM_LOG_DEBUG, "device is in bridge mode (XML), MAC 0x[%X][%X][%X][%X][%X][%X]\n",
						IPACM_Iface::ipacmcfg->bridge_mac[0],
						IPACM_Iface::ipacmcfg->bridge_mac[1],
						IPACM_Iface::ipacmcfg->bridge_mac[2],
						IPACM_Iface::ipacmcfg->bridge_mac[3],
						IPACM_Iface::ipacmcfg->bridge_mac[4],
						IPACM_Iface::ipacmcfg->bridge_mac[5]);
				}

				pHeaderDescriptor->commit = true;
				pHeaderDescriptor->num_hdrs = 1;

				memset(pHeaderDescriptor->hdr[0].name, 0,
								sizeof(pHeaderDescriptor->hdr[0].name));

				snprintf(index,sizeof(index), "_%d", ipa_if_num);
				strlcpy(pHeaderDescriptor->hdr[0].name, index, sizeof(pHeaderDescriptor->hdr[0].name));
				pHeaderDescriptor->hdr[0].name[IPA_RESOURCE_NAME_MAX-1] = '\0';
				if (strlcat(pHeaderDescriptor->hdr[0].name, IPA_ETH_HDR_NAME_v4, sizeof(pHeaderDescriptor->hdr[0].name)) > IPA_RESOURCE_NAME_MAX)
				{
					IPACM_LOG(IPACM_LOG_ERR, " header name construction failed exceed length (%d)\n", strlen(pHeaderDescriptor->hdr[0].name));
					res = IPACM_FAILURE;
					goto fail;
				}

				snprintf(index,sizeof(index), "_%d", header_name_count);
				if (strlcat(pHeaderDescriptor->hdr[0].name, index, sizeof(pHeaderDescriptor->hdr[0].name)) > IPA_RESOURCE_NAME_MAX)
				{
					IPACM_LOG(IPACM_LOG_ERR, " header name construction failed exceed length (%d)\n", strlen(pHeaderDescriptor->hdr[0].name));
					res = IPACM_FAILURE;
					goto fail;
				}

#ifdef FEATURE_VLAN_MPDN
				if(isVlan)
				{
					snprintf(index,sizeof(index), "_%d", vlan_id);
					if (strlcat(pHeaderDescriptor->hdr[0].name, index, sizeof(pHeaderDescriptor->hdr[0].name)) > IPA_RESOURCE_NAME_MAX)
					{
						IPACM_LOG(IPACM_LOG_ERR, " header name construction failed exceed length (%d)\n", strlen(pHeaderDescriptor->hdr[0].name));
						res = IPACM_FAILURE;
						goto fail;
					}
				}
#endif

				pHeaderDescriptor->hdr[0].hdr_len = sCopyHeader.hdr_len;
				hdr_len = sCopyHeader.hdr_len;
				pHeaderDescriptor->hdr[0].type = sCopyHeader.type;
				pHeaderDescriptor->hdr[0].hdr_hdl = -1;
				pHeaderDescriptor->hdr[0].is_partial = 0;
				pHeaderDescriptor->hdr[0].status = -1;

				if(m_header.AddHeader(pHeaderDescriptor) == false ||
					pHeaderDescriptor->hdr[0].status != 0)
				{
					IPACM_LOG(IPACM_LOG_ERR, "ioctl IPA_IOC_ADD_HDR failed: %d\n", pHeaderDescriptor->hdr[0].status);
					res = IPACM_FAILURE;
					goto fail;
				}

				get_client_memptr(eth_client, num_eth_client)->hdr_hdl_v4 = pHeaderDescriptor->hdr[0].hdr_hdl;
				IPACM_LOG(IPACM_LOG_INFO, "eth-client(%d) v4 full header name:%s header handle:(0x%x), Len:%d\n",
												num_eth_client,
												pHeaderDescriptor->hdr[0].name,
												get_client_memptr(eth_client, num_eth_client)->hdr_hdl_v4,
												hdr_len);
				get_client_memptr(eth_client, num_eth_client)->ipv4_header_set=true;

				break;
			}
		}


		/* copy partial header for v6*/
		for (cnt=0; cnt<tx_prop->num_tx_props; cnt++)
		{
			if(tx_prop->tx[cnt].ip==IPA_IP_v6)
			{

				IPACM_LOG(IPACM_LOG_DEBUG, "Got partial v6-header name from %d tx props\n", cnt);
				memset(&sCopyHeader, 0, sizeof(sCopyHeader));
				memcpy(sCopyHeader.name,
						tx_prop->tx[cnt].hdr_name,
							sizeof(sCopyHeader.name));

				IPACM_LOG(IPACM_LOG_DEBUG, "header name: %s in tx:%d\n", sCopyHeader.name,cnt);
				if (m_header.CopyHeader(&sCopyHeader) == false)
				{
					perror("ioctl copy header failed");
					IPACM_LOG(IPACM_LOG_ERR, "ioctl copy header failed\n");
					res = IPACM_FAILURE;
					goto fail;
				}

				IPACM_LOG(IPACM_LOG_DEBUG, "header length: %d, paritial: %d\n", sCopyHeader.hdr_len, sCopyHeader.is_partial);
				IPACM_LOG(IPACM_LOG_DEBUG, "header eth2_ofst_valid: %d, eth2_ofst: %d\n", sCopyHeader.is_eth2_ofst_valid, sCopyHeader.eth2_ofst);
				if (sCopyHeader.hdr_len > IPA_HDR_MAX_SIZE)
				{
					IPACM_LOG(IPACM_LOG_ERR, "header oversize\n");
					res = IPACM_FAILURE;
					goto fail;
				}
				else
				{
					memcpy(pHeaderDescriptor->hdr[0].hdr,
							sCopyHeader.hdr,
								sCopyHeader.hdr_len);
				}

				/* copy client mac_addr to partial header */
				if (sCopyHeader.is_eth2_ofst_valid)
				{
					memcpy(&pHeaderDescriptor->hdr[0].hdr[sCopyHeader.eth2_ofst],
						mac_addr,
						IPA_MAC_ADDR_SIZE);
				}
#ifdef FEATURE_VLAN_MPDN
				/* 802.1Q header (comes after dst and src MAC)
				   --------------------------------------------
				   |    0   |    1   |     2    |    3        |
				   --------------------------------------------
				   |       TPID(2B)  |       TCI(2B)          |
				   --------------------------------------------
				   |                 |   PCP+|  VLAN ID(12b)  |
				   |                 |DEI(4b)|                |
				   --------------------------------------------
				*/
				if(isVlan)
				{
					vlan_tci =
						(*((uint16_t *)&(pHeaderDescriptor->hdr[0].hdr[sCopyHeader.eth2_ofst +
							2 * IPA_MAC_ADDR_SIZE +
							VLAN_TPID_SIZE])));
					vlan_tci = (vlan_tci & ~VLAN_VID_MASK) | (vlan_id & VLAN_VID_MASK);
#ifdef IPA_VLAN_PRIORITY
					/* update priority field */
					vlan_tci = (vlan_tci & ~VLAN_PRI_MASK) | ((priority <<13) & VLAN_PRI_MASK);
#endif
					/* change vlan_tci to HW format */
					vlan_tci = htons(vlan_tci);

					memcpy(&pHeaderDescriptor->hdr[0].hdr[sCopyHeader.eth2_ofst +
						2 * IPA_MAC_ADDR_SIZE +
						VLAN_TPID_SIZE],
						&vlan_tci,
						sizeof(vlan_tci));

					IPACM_LOG(IPACM_LOG_DEBUG, "v6 updated the vlan_tci, now 0x%X, vlan tag is 0x%X\n", vlan_tci,
						*((uint32_t *)&(pHeaderDescriptor->hdr[0].hdr[sCopyHeader.eth2_ofst +
							2 * IPA_MAC_ADDR_SIZE])));
				}
				/* VLAN case */
				if(bridge)
				{
					memcpy(&pHeaderDescriptor->hdr[0].hdr[sCopyHeader.eth2_ofst +
						IPA_MAC_ADDR_SIZE],
						bridge->bridge_mac,
						IPA_MAC_ADDR_SIZE);
					IPACM_LOG(IPACM_LOG_DEBUG, "device is in bridge mode (VLAN), MAC 0x[%X][%X][%X][%X][%X][%X]\n",
						bridge->bridge_mac[0],
						bridge->bridge_mac[1],
						bridge->bridge_mac[2],
						bridge->bridge_mac[3],
						bridge->bridge_mac[4],
						bridge->bridge_mac[5]);
				}
				/* non VLAN case */
				else
#endif
				if(IPACM_Iface::ipacmcfg->ipacm_mpdn_enable)
				{
					/* replace src mac to bridge mac_addr if any  */
					if (IPACM_Iface::ipacmcfg->ipa_bridge_enable)
					{
						memcpy(&pHeaderDescriptor->hdr[0].hdr[sCopyHeader.eth2_ofst+IPA_MAC_ADDR_SIZE],
								IPACM_Iface::ipacmcfg->bridge_mac,
								IPA_MAC_ADDR_SIZE);
						IPACM_LOG(IPACM_LOG_DEBUG, "device is in bridge mode (XML), MAC 0x[%X][%X][%X][%X][%X][%X]\n",
							IPACM_Iface::ipacmcfg->bridge_mac[0],
							IPACM_Iface::ipacmcfg->bridge_mac[1],
							IPACM_Iface::ipacmcfg->bridge_mac[2],
							IPACM_Iface::ipacmcfg->bridge_mac[3],
							IPACM_Iface::ipacmcfg->bridge_mac[4],
							IPACM_Iface::ipacmcfg->bridge_mac[5]);
					}
				}

				pHeaderDescriptor->commit = true;
				pHeaderDescriptor->num_hdrs = 1;

				memset(pHeaderDescriptor->hdr[0].name, 0,
					 sizeof(pHeaderDescriptor->hdr[0].name));

				snprintf(index,sizeof(index), "_%d", ipa_if_num);
				strlcpy(pHeaderDescriptor->hdr[0].name, index, sizeof(pHeaderDescriptor->hdr[0].name));
				pHeaderDescriptor->hdr[0].name[IPA_RESOURCE_NAME_MAX-1] = '\0';
				if (strlcat(pHeaderDescriptor->hdr[0].name, IPA_ETH_HDR_NAME_v6, sizeof(pHeaderDescriptor->hdr[0].name)) > IPA_RESOURCE_NAME_MAX)
				{
					IPACM_LOG(IPACM_LOG_ERR, " header name construction failed exceed length (%d)\n", strlen(pHeaderDescriptor->hdr[0].name));
					res = IPACM_FAILURE;
					goto fail;
				}
				snprintf(index,sizeof(index), "_%d", header_name_count);
				if (strlcat(pHeaderDescriptor->hdr[0].name, index, sizeof(pHeaderDescriptor->hdr[0].name)) > IPA_RESOURCE_NAME_MAX)
				{
					IPACM_LOG(IPACM_LOG_ERR, " header name construction failed exceed length (%d)\n", strlen(pHeaderDescriptor->hdr[0].name));
					res = IPACM_FAILURE;
					goto fail;
				}

#ifdef FEATURE_VLAN_MPDN
				if(isVlan)
				{
					snprintf(index,sizeof(index), "_%d", vlan_id);
					if (strlcat(pHeaderDescriptor->hdr[0].name, index, sizeof(pHeaderDescriptor->hdr[0].name)) > IPA_RESOURCE_NAME_MAX)
					{
						IPACM_LOG(IPACM_LOG_ERR, " header name construction failed exceed length (%d)\n", strlen(pHeaderDescriptor->hdr[0].name));
						res = IPACM_FAILURE;
						goto fail;
					}
				}
#endif

				pHeaderDescriptor->hdr[0].hdr_len = sCopyHeader.hdr_len;
				hdr_len = sCopyHeader.hdr_len;
				pHeaderDescriptor->hdr[0].type = sCopyHeader.type;
				pHeaderDescriptor->hdr[0].hdr_hdl = -1;
				pHeaderDescriptor->hdr[0].is_partial = 0;
				pHeaderDescriptor->hdr[0].status = -1;

				if (m_header.AddHeader(pHeaderDescriptor) == false ||
						pHeaderDescriptor->hdr[0].status != 0)
				{
					IPACM_LOG(IPACM_LOG_ERR, "ioctl IPA_IOC_ADD_HDR failed: %d\n", pHeaderDescriptor->hdr[0].status);
					res = IPACM_FAILURE;
					goto fail;
				}

				get_client_memptr(eth_client, num_eth_client)->hdr_hdl_v6 = pHeaderDescriptor->hdr[0].hdr_hdl;
				IPACM_LOG(IPACM_LOG_INFO, "eth-client(%d) v6 full header name:%s header handle:(0x%x) Len:%d\n",
						 num_eth_client,
						 pHeaderDescriptor->hdr[0].name,
									 get_client_memptr(eth_client, num_eth_client)->hdr_hdl_v6,
									 hdr_len);

									get_client_memptr(eth_client, num_eth_client)->ipv6_header_set=true;

				break;

			}
		}
		/* initialize eth client*/
		get_client_memptr(eth_client, num_eth_client)->route_rule_set_v4 = false;
		get_client_memptr(eth_client, num_eth_client)->route_rule_set_v6 = 0;
		get_client_memptr(eth_client, num_eth_client)->ipv4_set = false;
		get_client_memptr(eth_client, num_eth_client)->ipv6_set = 0;
#ifdef FEATURE_IPACM_PER_CLIENT_STATS
		IPACM_LOG(IPACM_LOG_DEBUG, "Is ODU client? %s\n", is_odu?"Yes":"No");
		/* to handle scenario if stats event received from QCMAP first and later ECM connect is received */
		if (IPACM_Iface::ipacmcfg->ipacm_lan_stats_enable == true &&
				get_lan_stats_index(get_client_memptr(eth_client,
						num_eth_client)->mac) == -1 &&
				IPACM_Iface::ipacmcfg->client_in_stats_cache(mac_addr) == true)
		{
			handle_stats_client_connect(IPACM_Iface::ipacmcfg->iface_table[ipa_if_num].netlink_interface_index, mac_addr);
		}
		get_client_memptr(eth_client, num_eth_client)->ipv4_ul_rules_set = false;
		get_client_memptr(eth_client, num_eth_client)->ipv6_ul_rules_set = false;
		get_client_memptr(eth_client, num_eth_client)->lan_stats_idx = get_lan_stats_index(get_client_memptr(eth_client, num_eth_client)->mac);
		memset(get_client_memptr(eth_client, num_eth_client)->wan_ul_fl_rule_hdl_v4, 0, IPA_MAX_NUM_PROPS * MAX_WAN_UL_FILTER_RULES * sizeof(uint32_t));
		memset(get_client_memptr(eth_client, num_eth_client)->wan_ul_fl_rule_hdl_v6, 0, IPA_MAX_NUM_PROPS * MAX_WAN_UL_FILTER_RULES * sizeof(uint32_t));
#endif
		clnt_indx = num_eth_client;
		num_eth_client++;
#ifdef FEATURE_IPACM_PER_CLIENT_STATS
		if (IPACM_Iface::ipacmcfg->ipacm_lan_stats_enable == true &&
			get_client_memptr(eth_client, clnt_indx)->lan_stats_idx != -1)
		{
			for(idx = 0; idx < clnt_indx; idx++)
			{
				/* check if already same mac client neighbor recieved populate its counter */
				if(memcmp(get_client_memptr(eth_client, idx)->mac,
						get_client_memptr(eth_client, clnt_indx)->mac,IPA_MAC_ADDR_SIZE) == 0 &&
						get_client_memptr(eth_client, idx)->index_populated == true)
				{
					get_client_memptr(eth_client, clnt_indx)->ul_cnt_idx = get_client_memptr(eth_client, idx)->ul_cnt_idx;
					get_client_memptr(eth_client, clnt_indx)->dl_cnt_idx = get_client_memptr(eth_client, idx)->dl_cnt_idx;
					get_client_memptr(eth_client, clnt_indx)->index_populated = true;
					header_name_count++; //keep increasing header_name_count
					res = IPACM_SUCCESS;
					IPACM_LOG(IPACM_LOG_DEBUG, "header_name_count: %d\n", header_name_count);
					IPACM_LOG(IPACM_LOG_DEBUG, "eth client number: %d\n", num_eth_client);
					goto fail;
				}
			}

			/* Store the client info at WAN driver. */
			client_info = (struct wan_ioctl_lan_client_info *)malloc(sizeof(struct wan_ioctl_lan_client_info));
			if (client_info == NULL)
			{
				IPACM_LOG(IPACM_LOG_ERR, "Unable to allocate memory\n");
				res = IPACM_FAILURE;
				goto fail;
			}
			memset(client_info, 0, sizeof(struct wan_ioctl_lan_client_info));
			if (ipa_if_cate == LAN_IF)
			{
				client_info->device_type = IPACM_CLIENT_DEVICE_TYPE_USB;
			}
			else if (ipa_if_cate == ODU_IF && is_odu == true)
			{
				client_info->device_type = IPACM_CLIENT_DEVICE_TYPE_ODU;
			}
			else if (ipa_if_cate == ODU_IF)
			{
				client_info->device_type = IPACM_CLIENT_DEVICE_TYPE_ETH;
			}
			else
			{
				IPACM_LOG(IPACM_LOG_ERR, "Unsupported interface category: %d\n", ipa_if_cate);
				res = IPACM_FAILURE;
				goto fail;
			}
			memcpy(client_info->mac,
					mac_addr,
					IPA_MAC_ADDR_SIZE);
			client_info->client_init = 1;
			client_info->client_idx = get_client_memptr(eth_client, clnt_indx)->lan_stats_idx;
			client_info->ul_src_pipe = (enum ipa_client_type) IPA_CLIENT_MAX;
			client_info->hdr_len = hdr_len;
#ifdef IPA_HW_FNR_STATS
			if (IPACM_Wan::ipacmcfg->hw_fnr_stats_support && !get_client_memptr(eth_client, clnt_indx)->index_populated)
			{
				int cnt_idx;
				pthread_mutex_lock(&IPACM_Iface::ipacmcfg->cnt_idx_lock);
				cnt_idx = IPACM_Iface::ipacmcfg->get_free_cnt_idx();
				pthread_mutex_unlock(&IPACM_Iface::ipacmcfg->cnt_idx_lock);
				if (cnt_idx == -1)
				{
					IPACM_LOG(IPACM_LOG_ERR, "Got invalid cnt_idx. Abort\n");
					res = IPACM_FAILURE;
					goto fail;
				}
				client_info->ul_cnt_idx = cnt_idx;
				client_info->dl_cnt_idx = cnt_idx + 1;
				get_client_memptr(eth_client, clnt_indx)->ul_cnt_idx = client_info->ul_cnt_idx;
				get_client_memptr(eth_client, clnt_indx)->dl_cnt_idx = client_info->dl_cnt_idx;
				get_client_memptr(eth_client, clnt_indx)->index_populated = true;
			}
#endif //IPA_HW_FNR_STATS
			if (rx_prop)
			{
				client_info->ul_src_pipe = rx_prop->rx[0].src_pipe;
			}
			if (set_lan_client_info(client_info))
			{
				res = IPACM_FAILURE;
				/* Reset the mac from active list. */
				reset_active_lan_stats_index(get_client_memptr(eth_client, clnt_indx)->lan_stats_idx, mac_addr);
				/* Add the mac to inactive list. */
				get_free_inactive_lan_stats_index(mac_addr);
				get_client_memptr(eth_client, clnt_indx)->lan_stats_idx = -1;
				goto fail;
			}
			if (IPACM_Wan::isWanUP(ipa_if_num))
			{
				if(IPACM_Wan::backhaul_is_sta_mode == false)
				{
					ext_prop = IPACM_Iface::ipacmcfg->GetExtProp(IPA_IP_v4);
#ifdef IPA_HW_FNR_STATS
					if (IPACM_Wan::ipacmcfg->hw_fnr_stats_support)
						install_uplink_filter_rule_per_client_v2(ext_prop, IPA_IP_v4, IPACM_Wan::getXlat_Mux_Id(),
							get_client_memptr(eth_client, clnt_indx)->mac,
							get_client_memptr(eth_client, clnt_indx)->ul_cnt_idx);
					else
#endif //IPA_HW_FNR_STATS
						install_uplink_filter_rule_per_client(ext_prop, IPA_IP_v4, IPACM_Wan::getXlat_Mux_Id(),
							get_client_memptr(eth_client, clnt_indx)->mac);
					get_client_memptr(eth_client, clnt_indx)->ipv4_ul_rules_set = true;
				}
			}
			if(IPACM_Wan::isWanUP_V6(ipa_if_num))
			{
				if(IPACM_Wan::backhaul_is_sta_mode == false)
				{
					ext_prop = IPACM_Iface::ipacmcfg->GetExtProp(IPA_IP_v6);
#ifdef IPA_HW_FNR_STATS
					if (IPACM_Wan::ipacmcfg->hw_fnr_stats_support)
						install_uplink_filter_rule_per_client_v2(ext_prop, IPA_IP_v6, 0,
						 get_client_memptr(eth_client, clnt_indx)->mac, get_client_memptr(eth_client, clnt_indx)->ul_cnt_idx);
					else
#endif //IPA_HW_FNR_STATS
						install_uplink_filter_rule_per_client(ext_prop, IPA_IP_v6, 0,
						 get_client_memptr(eth_client, clnt_indx)->mac);
					get_client_memptr(eth_client, clnt_indx)->ipv6_ul_rules_set = true;
				}
			}
		}
#endif
		header_name_count++; //keep increasing header_name_count
		res = IPACM_SUCCESS;
		IPACM_LOG(IPACM_LOG_DEBUG, "header_name_count: %d\n", header_name_count);
		IPACM_LOG(IPACM_LOG_INFO, "eth client number: %d\n", num_eth_client);
	}
	else
	{
		return res;
	}
fail:
	if(client_info != NULL)
		free(client_info);
	if(pHeaderDescriptor != NULL)
		free(pHeaderDescriptor);
	return res;
}

/*handle eth client */
int IPACM_Lan::handle_eth_client_ipaddr(ipacm_event_data_all *data)
{
	int clnt_indx = 0;
	int v6_num = 0;
	uint32_t ipv6_link_local_prefix = 0xFE800000;
	uint32_t ipv6_link_local_prefix_mask = 0xFFC00000;
	uint16_t vlan_id = 0;
	ipacm_event_data_all data_all;
	std::list <ipacm_event_data_all>::iterator it;

	IPACM_LOG(IPACM_LOG_DEBUG, "number of eth clients: %d\n",num_eth_client);
	IPACM_LOG(IPACM_LOG_DEBUG, "event MAC %02x:%02x:%02x:%02x:%02x:%02x\n",
					 data->mac_addr[0],
					 data->mac_addr[1],
					 data->mac_addr[2],
					 data->mac_addr[3],
					 data->mac_addr[4],
					 data->mac_addr[5]);
	memset(&data_all, 0, sizeof(ipacm_event_data_all));

	/* checking instance ip_type */
	if((data->iptype != ip_type) && (ip_type != IPA_IP_MAX))
	{
		IPACM_LOG(IPACM_LOG_WARN, "inconsistent iptype. iptype = %d, instance ip_type = %d\n", data->iptype, ip_type);
		return IPACM_FAILURE;
	}
#ifdef FEATURE_VLAN_MPDN
	if(is_vlan_event(data->iface_name))
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "handling vlan ETH client ip address for iface %s\n", data->iface_name);
		if(IPACM_Iface::ipacmcfg->get_vlan_id(data->iface_name, &vlan_id))
		{
			IPACM_LOG(IPACM_LOG_ERR, "Failed getting vlan id for iface %s\n", data->iface_name);
			return IPACM_FAILURE;
		}
	}
#endif

	clnt_indx = get_eth_client_index(data->mac_addr, vlan_id);
	if(clnt_indx == IPACM_INVALID_INDEX)
	{
		IPACM_LOG(IPACM_LOG_ERR, "eth client not found/attached \n");
		return IPACM_FAILURE;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "Ip-type received %d\n", data->iptype);
	if (data->iptype == IPA_IP_v4)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "ipv4 address: 0x%x, vlan-id: %d, device_type %d\n", data->ipv4_addr, vlan_id, device_type);
		if (data->ipv4_addr != 0) /* not 0.0.0.0 */
		{
			if (IPACM_Iface::ipacmcfg->is_ip_pass_enabled(device_type,
				data->mac_addr, vlan_id))
			{
				/* check if the ip is in private subnet and ignore. */
				if (IPACM_Iface::ipacmcfg->isPrivateSubnet(data->ipv4_addr))
				{
					/* Special handling for USB for IPPT NAT-enable */
					if(device_type != IPACM_CLIENT_DEVICE_TYPE_USB)
					{
						IPACM_LOG(IPACM_LOG_DEBUG, "Client is in IP passthrough mode, but got private IP: 0x%x\n", data->ipv4_addr);
						return IPACM_FAILURE;
					}
				}
			}
			else
			{
				/* Check if the IP is not in private subnet and ignore. */
				if (!IPACM_Iface::ipacmcfg->isPrivateSubnet(data->ipv4_addr))
				{
					IPACM_LOG(IPACM_LOG_INFO, "Client is not in IP passthrough mode, but got public IP: 0x%x\n", data->ipv4_addr);
					return IPACM_FAILURE;
				}
			}

			if (get_client_memptr(eth_client, clnt_indx)->ipv4_set == false)
			{
				get_client_memptr(eth_client, clnt_indx)->v4_addr = data->ipv4_addr;
				get_client_memptr(eth_client, clnt_indx)->ipv4_set = true;
				IPACM_LOG(IPACM_LOG_INFO, "Client ipv4 address 0x%x is assign to eth client\n", data->ipv4_addr);
			}
			else
			{
			   /* check if client got new IPv4 address*/
			   if(data->ipv4_addr == get_client_memptr(eth_client, clnt_indx)->v4_addr)
			   {
				IPACM_LOG(IPACM_LOG_DEBUG, "Already setup ipv4 addr for client:%d, ipv4 address didn't change\n", clnt_indx);
				 return IPACM_FAILURE;
			   }
			   else
			   {
					IPACM_LOG(IPACM_LOG_INFO, "ipv4 addr for client:%d is changed \n", clnt_indx);
					/* delete NAT rules first */
					CtList->HandleNeighIpAddrDelEvt(get_client_memptr(eth_client, clnt_indx)->v4_addr);
					delete_eth_rtrules(clnt_indx,IPA_IP_v4);
					get_client_memptr(eth_client, clnt_indx)->route_rule_set_v4 = false;
					get_client_memptr(eth_client, clnt_indx)->v4_addr = data->ipv4_addr;
				}
			}
		}
		else
		{
		    IPACM_LOG(IPACM_LOG_ERR, "Invalid client IPv4 address \n");
		    return IPACM_FAILURE;
		}
	}
	else
	{
		if ((data->ipv6_addr[0] != 0) || (data->ipv6_addr[1] != 0) ||
				(data->ipv6_addr[2] != 0) || (data->ipv6_addr[3] || 0)) /* check if all 0 not valid ipv6 address */
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "ipv6 address: 0x%x:%x:%x:%x\n", data->ipv6_addr[0], data->ipv6_addr[1], data->ipv6_addr[2], data->ipv6_addr[3]);
                        /* on dual-nad v6 case, NAD1 client new_neigh will come to NAD2 should treat prefix rule to NAD1 to handle multiple Ipv6 neighbor address */
			if(IPACM_Iface::ipacmcfg->ipacm_nad2_v6_enable)
			{
				if(!IPACM_Wan::is_global_ipv6_addr(data->ipv6_addr))
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "Ignore LL address\n");
					return IPACM_SUCCESS;
				}
				if(get_client_memptr(eth_client, clnt_indx)->ipv6_set)
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "Already prefix v6 address is set\n");
					return IPACM_SUCCESS;
				}
				else
				{
					get_client_memptr(eth_client,clnt_indx)->v6_addr[get_client_memptr(eth_client, clnt_indx)->ipv6_set][0]
						= get_client_memptr(eth_client,clnt_indx)->client_backhaul_prefix[0];
                    get_client_memptr(eth_client, clnt_indx)->v6_addr[get_client_memptr(eth_client, clnt_indx)->ipv6_set][1]
						= get_client_memptr(eth_client,clnt_indx)->client_backhaul_prefix[1];
                    get_client_memptr(eth_client, clnt_indx)->v6_addr[get_client_memptr(eth_client, clnt_indx)->ipv6_set][2] = 0;
                    get_client_memptr(eth_client, clnt_indx)->v6_addr[get_client_memptr(eth_client, clnt_indx)->ipv6_set][3] = 0;
                    get_client_memptr(eth_client, clnt_indx)->ipv6_set++;
				}
				return IPACM_SUCCESS;
			}
			else if(IPACM_Iface::ipacmcfg->ipacm_mpdn_enable)
			{
#ifdef FEATURE_IPV6_NAT
				if(IPACM_Iface::ipacmcfg->ipv6_nat_enable &&
					IPACM_Iface::ipacmcfg->is_unique_local_ipv6_addr(data->ipv6_addr))
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "ipv6 nat enabled - add ULA ip address\n")
				} else
#endif
				if( (((data->ipv6_addr[0] & ipv6_link_local_prefix_mask) != (ipv6_link_local_prefix & ipv6_link_local_prefix_mask)) &&
						!IPACM_Iface::ipacmcfg->is_unique_local_ipv6_addr(data->ipv6_addr)) &&
#ifdef FEATURE_VLAN_MPDN
					/* returns true if a VLAN PDN or default PDN should be offloaded */
					IPACM_Iface::ipacmcfg->is_offload_ipv6_prefix(data->ipv6_addr) != true)
#else
					memcmp(ipv6_prefix, data->ipv6_addr, sizeof(ipv6_prefix)) != 0)
#endif
				{
					if(handle_neigh_cache_ops(NEIGH_CLIENT_ADD, data) != IPACM_SUCCESS)
					{
						IPACM_LOG(IPACM_LOG_DEBUG, "Failed to add data in neigh cache\n");
					}
					IPACM_LOG(IPACM_LOG_DEBUG, "This global IPv6 address is not with correct prefix, ignore.\n");
					return IPACM_FAILURE;
				}
			}

			if(get_client_memptr(eth_client, clnt_indx)->ipv6_set < IPV6_NUM_ADDR)
                        {
                                for(v6_num=0;v6_num < get_client_memptr(eth_client, clnt_indx)->ipv6_set;v6_num++)
                                {
                                        if( data->ipv6_addr[0] == get_client_memptr(eth_client, clnt_indx)->v6_addr[v6_num][0] &&
                                                data->ipv6_addr[1] == get_client_memptr(eth_client, clnt_indx)->v6_addr[v6_num][1] &&
                                                data->ipv6_addr[2]== get_client_memptr(eth_client, clnt_indx)->v6_addr[v6_num][2] &&
                                                data->ipv6_addr[3] == get_client_memptr(eth_client, clnt_indx)->v6_addr[v6_num][3])
                                        {
                                                IPACM_LOG(IPACM_LOG_DEBUG, "Already see this ipv6 addr at position: %d for client:%d\n", v6_num, clnt_indx);
                                                return IPACM_FAILURE; /* not setup the RT rules*/
                                        }
                                }

                                /*
                                 * The client got new IPv6 address.
                                 * NOTE: The new address doesn't replace the existing one but being added (up to IPV6_NUM_ADDR),
                                 * so the previous IPv6 addresses of the client will not be deleted.
                                 */

                                get_client_memptr(eth_client, clnt_indx)->v6_addr[get_client_memptr(eth_client, clnt_indx)->ipv6_set][0] = data->ipv6_addr[0];
                                get_client_memptr(eth_client, clnt_indx)->v6_addr[get_client_memptr(eth_client, clnt_indx)->ipv6_set][1] = data->ipv6_addr[1];
                                get_client_memptr(eth_client, clnt_indx)->v6_addr[get_client_memptr(eth_client, clnt_indx)->ipv6_set][2] = data->ipv6_addr[2];
                                get_client_memptr(eth_client, clnt_indx)->v6_addr[get_client_memptr(eth_client, clnt_indx)->ipv6_set][3] = data->ipv6_addr[3];
                                get_client_memptr(eth_client, clnt_indx)->ipv6_set++;
                        }
                        else
                        {
                    		IPACM_LOG(IPACM_LOG_DEBUG, "Already got %d ipv6 addr for client:%d\n", IPV6_NUM_ADDR, clnt_indx);
							return IPACM_FAILURE;
                        } //else end
                }
        }
	return IPACM_SUCCESS;
}

/*handle eth client routing rule*/
int IPACM_Lan::handle_eth_client_route_rule(uint8_t *mac_addr, ipa_ip_type iptype, uint16_t vlan_id)
{
	struct ipa_ioc_add_rt_rule_v2 rt_rule{};
	struct ipa_rt_rule_add_v2 rt_rule_entry{}, *rulesPtr = nullptr;
	uint32_t tx_index;
	int eth_index,v6_num;
	const int NUM = 1;
	int ret = IPACM_FAILURE;

	if(tx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_INFO, "No rx properties registered for iface %s\n", dev_name);
		return IPACM_SUCCESS;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "Received mac_addr MAC %02x:%02x:%02x:%02x:%02x:%02x\n",
					 mac_addr[0], mac_addr[1], mac_addr[2],
					 mac_addr[3], mac_addr[4], mac_addr[5]);

	eth_index = get_eth_client_index(mac_addr, vlan_id);
	if (eth_index == IPACM_INVALID_INDEX)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "eth client not found/attached \n");
		return IPACM_SUCCESS;
	}

	if (iptype==IPA_IP_v4) {
		IPACM_LOG(IPACM_LOG_DEBUG, "eth client index: %d, ip-type: %d, ipv4_set:%d, ipv4_rule_set:%d \n", eth_index, iptype,
					 get_client_memptr(eth_client, eth_index)->ipv4_set,
					 get_client_memptr(eth_client, eth_index)->route_rule_set_v4);
	} else {
		IPACM_LOG(IPACM_LOG_DEBUG, "eth client index: %d, ip-type: %d, ipv6_set:%d, ipv6_rule_num:%d \n", eth_index, iptype,
					 get_client_memptr(eth_client, eth_index)->ipv6_set,
					 get_client_memptr(eth_client, eth_index)->route_rule_set_v6);
	}
	/* Add default routing rules if not set yet */
	if ((iptype == IPA_IP_v4
			 && get_client_memptr(eth_client, eth_index)->route_rule_set_v4 == false
			 && get_client_memptr(eth_client, eth_index)->ipv4_set == true)
			|| (iptype == IPA_IP_v6
		            && get_client_memptr(eth_client, eth_index)->route_rule_set_v6 < get_client_memptr(eth_client, eth_index)->ipv6_set
					))
	{
		if(IPACM_Iface::ipacmcfg->GetIPAVer() >= IPA_HW_None && IPACM_Iface::ipacmcfg->GetIPAVer() < IPA_HW_v4_0)
		{
			/* Add corresponding ipa_rm_resource_name of TX-endpoint up before IPV6 RT-rule set */
			IPACM_LOG(IPACM_LOG_DEBUG, "dev %s add producer dependency\n", dev_name);
			if (tx_prop != NULL)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "depend Got pipe %d rm index : %d \n", tx_prop->tx[0].dst_pipe, IPACM_Iface::ipacmcfg->ipa_client_rm_map_tbl[tx_prop->tx[0].dst_pipe]);
				IPACM_Iface::ipacmcfg->AddRmDepend(IPACM_Iface::ipacmcfg->ipa_client_rm_map_tbl[tx_prop->tx[0].dst_pipe],false);
			}
		}
		rulesPtr = reinterpret_cast<decltype(rulesPtr)>(malloc(sizeof(rt_rule_entry) * NUM));
		if (!rulesPtr) {
			IPACM_LOG(IPACM_LOG_ERR, "malloc failed: %zu\n", sizeof(rt_rule_entry) * NUM);
			return IPACM_FAILURE;
		}
		memset(rulesPtr, 0, sizeof(*rulesPtr) * NUM);
		rt_rule.rules = reinterpret_cast<decltype(rt_rule.rules)>(rulesPtr);
		rt_rule.commit = 1;
		rt_rule.num_rules = (uint8_t)NUM;
		rt_rule.ip = iptype;
		rt_rule.rule_add_size = sizeof(rt_rule_entry);
		for (tx_index = 0; tx_index < iface_query->num_tx_props; tx_index++)
		{
			if (IPACM_Iface::ipacmcfg->ipacm_qos_enable && tx_index >= 2)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Qos is enabled, install client rule only on default pipe, current tx_idx %d\n",tx_index);
				continue;
			}

			if (iptype != tx_prop->tx[tx_index].ip)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Tx:%d, ip-type: %d conflict ip-type: %d no RT-rule added\n",
					tx_index, tx_prop->tx[tx_index].ip, iptype);
				continue;
			}

			rt_rule_entry.at_rear = 0;

			if (iptype == IPA_IP_v4)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "client index(%d):ipv4 address: 0x%x\n", eth_index,
					get_client_memptr(eth_client, eth_index)->v4_addr);

				IPACM_LOG(IPACM_LOG_DEBUG, "client(%d): v4 header handle:(0x%x)\n",
					eth_index,
					get_client_memptr(eth_client, eth_index)->hdr_hdl_v4);
				strlcpy(rt_rule.rt_tbl_name, IPACM_Iface::ipacmcfg->rt_tbl_lan_v4.name,
					sizeof(rt_rule.rt_tbl_name));
				rt_rule.rt_tbl_name[IPA_RESOURCE_NAME_MAX - 1] = '\0';
				rt_rule_entry.rule.dst = tx_prop->tx[tx_index].dst_pipe;
				memcpy(&rt_rule_entry.rule.attrib, &tx_prop->tx[tx_index].attrib,
				       sizeof(rt_rule_entry.rule.attrib));
				rt_rule_entry.rule.attrib.attrib_mask |= IPA_FLT_DST_ADDR;
#ifdef IPA_L2TP_TUNNEL_UDP
				if(get_client_memptr(eth_client, eth_index)->is_l2tp_client)
				{
					rt_rule_entry.rule.hdr_proc_ctx_hdl = get_client_memptr(eth_client,
						eth_index)->dl_first_pass_hdr_proc_ctx_hdl[iptype];
				}
				else
				{
					rt_rule_entry.rule.hdr_hdl = get_client_memptr(eth_client, eth_index)->hdr_hdl_v4;
				}
#else
				rt_rule_entry.rule.hdr_hdl = get_client_memptr(eth_client, eth_index)->hdr_hdl_v4;
#endif
				rt_rule_entry.rule.attrib.u.v4.dst_addr = get_client_memptr(eth_client, eth_index)->v4_addr;
				rt_rule_entry.rule.attrib.u.v4.dst_addr_mask = 0xFFFFFFFF;

				if (IPACM_Iface::ipacmcfg->GetIPAVer() >= IPA_HW_v4_0)
				{
					rt_rule_entry.rule.hashable = true;
				}
				UapiHelper::ruleTtlUpdateSet(rt_rule_entry.rule);
				IPACM_LOG(IPACM_LOG_DEBUG, "ttl_update = %u\n", rt_rule_entry.rule.ttl_update);
				rulesPtr[0] = rt_rule_entry;
				if (!m_routing.addRules(&rt_rule))
				{
					IPACM_LOG(IPACM_LOG_ERR, "Routing rule addition failed!\n");
					free(rulesPtr);
					return IPACM_FAILURE;
				}

				ret = IPACM_SUCCESS;
				/* copy ipv4 RT hdl */
				get_client_memptr(eth_client, eth_index)->eth_rt_hdl[tx_index].eth_rt_rule_hdl_v4 = rulesPtr[0].rt_rule_hdl;
				IPACM_LOG(IPACM_LOG_DEBUG, "tx:%d, rt rule hdl=%x ip-type: %d\n", tx_index,
					get_client_memptr(eth_client, eth_index)->eth_rt_hdl[tx_index].eth_rt_rule_hdl_v4, iptype);
			}
			else
			{
				if(IPACM_Iface::ipacmcfg->ipacm_nad2_v6_enable)
				{
					if(get_client_memptr(eth_client, eth_index)->route_rule_set_v6)
					{
						IPACM_LOG(IPACM_LOG_DEBUG, "Already installed v6 route rule\n");
						return IPACM_FAILURE;
					}
				}
				for (v6_num = get_client_memptr(eth_client, eth_index)->route_rule_set_v6;
					 v6_num < get_client_memptr(eth_client, eth_index)->ipv6_set;
					 ++v6_num)
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "client(%d): v6 header handle:(0x%x)\n",
						eth_index,
						get_client_memptr(eth_client, eth_index)->hdr_hdl_v6);

					/* v6 LAN_RT_TBL */
					strlcpy(rt_rule.rt_tbl_name, IPACM_Iface::ipacmcfg->rt_tbl_v6.name,
						sizeof(rt_rule.rt_tbl_name));
					rt_rule.rt_tbl_name[IPA_RESOURCE_NAME_MAX - 1] = '\0';
					/* Support QCMAP LAN traffic feature, send to A5 */
					rt_rule_entry.rule.dst = IPA_CLIENT_APPS_LAN_CONS;
					memset(&rt_rule_entry.rule.attrib, 0, sizeof(rt_rule_entry.rule.attrib));
					rt_rule_entry.rule.hdr_hdl = 0;
					rt_rule_entry.rule.attrib.attrib_mask |= IPA_FLT_DST_ADDR;
					rt_rule_entry.rule.attrib.u.v6.dst_addr[0] =
						get_client_memptr(eth_client, eth_index)->v6_addr[v6_num][0];
					rt_rule_entry.rule.attrib.u.v6.dst_addr[1] =
						get_client_memptr(eth_client, eth_index)->v6_addr[v6_num][1];
					rt_rule_entry.rule.attrib.u.v6.dst_addr[2] =
						get_client_memptr(eth_client, eth_index)->v6_addr[v6_num][2];
					rt_rule_entry.rule.attrib.u.v6.dst_addr[3] =
						get_client_memptr(eth_client, eth_index)->v6_addr[v6_num][3];
					rt_rule_entry.rule.attrib.u.v6.dst_addr_mask[0] = 0xFFFFFFFF;
					rt_rule_entry.rule.attrib.u.v6.dst_addr_mask[1] = 0xFFFFFFFF;
					rt_rule_entry.rule.attrib.u.v6.dst_addr_mask[2] = 0xFFFFFFFF;
					rt_rule_entry.rule.attrib.u.v6.dst_addr_mask[3] = 0xFFFFFFFF;
					if(IPACM_Iface::ipacmcfg->ipacm_nad2_v6_enable)
					{
						if(!IPACM_Wan::is_global_ipv6_addr(
							get_client_memptr(eth_client, eth_index)->v6_addr[v6_num]))
						{
							IPACM_LOG(IPACM_LOG_DEBUG, "Ignore LL address\n");
							return IPACM_FAILURE;
						}
						rt_rule_entry.rule.attrib.u.v6.dst_addr_mask[2] = 0;
						rt_rule_entry.rule.attrib.u.v6.dst_addr_mask[3] = 0;
					}
#ifdef FEATURE_IPA_V3
					rt_rule_entry.rule.hashable = true;
#endif
					rulesPtr[0] = rt_rule_entry;
					if (!m_routing.addRules(&rt_rule))
					{
						IPACM_LOG(IPACM_LOG_ERR, "Routing rule addition failed!\n");
						free(rulesPtr);
						return IPACM_FAILURE;
					}

					get_client_memptr(eth_client, eth_index)->eth_rt_hdl[tx_index].eth_rt_rule_hdl_v6[v6_num] = rulesPtr[0].rt_rule_hdl;
					IPACM_LOG(IPACM_LOG_DEBUG, "tx:%d, rt rule hdl=%x ip-type: %d\n", tx_index,
						get_client_memptr(eth_client, eth_index)->eth_rt_hdl[tx_index].eth_rt_rule_hdl_v6[v6_num], iptype);

					/*Copy same rule to v6 WAN RT TBL*/
					strlcpy(rt_rule.rt_tbl_name, IPACM_Iface::ipacmcfg->rt_tbl_wan_v6.name,
						sizeof(rt_rule.rt_tbl_name));
					rt_rule.rt_tbl_name[IPA_RESOURCE_NAME_MAX - 1] = '\0';
					/* Downlink traffic from Wan iface, directly through IPA */
					rt_rule_entry.rule.dst = tx_prop->tx[tx_index].dst_pipe;
					memcpy(&rt_rule_entry.rule.attrib, &tx_prop->tx[tx_index].attrib,
						sizeof(rt_rule_entry.rule.attrib));
#ifdef IPA_L2TP_TUNNEL_UDP
					if(get_client_memptr(eth_client, eth_index)->is_l2tp_client)
					{
						rt_rule_entry.rule.hdr_proc_ctx_hdl = get_client_memptr(eth_client,
							eth_index)->dl_first_pass_hdr_proc_ctx_hdl[iptype];
					}
					else
					{
						rt_rule_entry.rule.hdr_hdl = get_client_memptr(eth_client,
							eth_index)->hdr_hdl_v6;
					}
#else
					rt_rule_entry.rule.hdr_hdl = get_client_memptr(eth_client, eth_index)->hdr_hdl_v6;
#endif
					rt_rule_entry.rule.attrib.attrib_mask |= IPA_FLT_DST_ADDR;
					rt_rule_entry.rule.attrib.u.v6.dst_addr[0] = get_client_memptr(eth_client, eth_index)->v6_addr[v6_num][0];
					rt_rule_entry.rule.attrib.u.v6.dst_addr[1] = get_client_memptr(eth_client, eth_index)->v6_addr[v6_num][1];
					rt_rule_entry.rule.attrib.u.v6.dst_addr[2] = get_client_memptr(eth_client, eth_index)->v6_addr[v6_num][2];
					rt_rule_entry.rule.attrib.u.v6.dst_addr[3] = get_client_memptr(eth_client, eth_index)->v6_addr[v6_num][3];
					rt_rule_entry.rule.attrib.u.v6.dst_addr_mask[0] = 0xFFFFFFFF;
					rt_rule_entry.rule.attrib.u.v6.dst_addr_mask[1] = 0xFFFFFFFF;
					rt_rule_entry.rule.attrib.u.v6.dst_addr_mask[2] = 0xFFFFFFFF;
					rt_rule_entry.rule.attrib.u.v6.dst_addr_mask[3] = 0xFFFFFFFF;
					if(IPACM_Iface::ipacmcfg->ipacm_nad2_v6_enable)
					{
						if(!IPACM_Wan::is_global_ipv6_addr(
							get_client_memptr(eth_client, eth_index)->v6_addr[v6_num]))
						{
							IPACM_LOG(IPACM_LOG_DEBUG, "Ignore LL address\n");
							return IPACM_FAILURE;
						}
						rt_rule_entry.rule.attrib.u.v6.dst_addr_mask[2] = 0;
						rt_rule_entry.rule.attrib.u.v6.dst_addr_mask[3] = 0;
					}
#ifdef FEATURE_IPA_V3
					rt_rule_entry.rule.hashable = true;
#endif
					UapiHelper::ruleTtlUpdateSet(rt_rule_entry.rule);
					IPACM_LOG(IPACM_LOG_DEBUG, "ttl_update = %u\n", rt_rule_entry.rule.ttl_update);
					rulesPtr[0] = rt_rule_entry;
					if (!m_routing.addRules(&rt_rule))
					{
						IPACM_LOG(IPACM_LOG_ERR, "Routing rule addition failed!\n");
						free(rulesPtr);
						return IPACM_FAILURE;
					}
					ret = IPACM_SUCCESS;
					get_client_memptr(eth_client, eth_index)->eth_rt_hdl[tx_index].eth_rt_rule_hdl_v6_wan[v6_num] =
							 rulesPtr[0].rt_rule_hdl;
					IPACM_LOG(IPACM_LOG_DEBUG, "tx:%d, rt rule hdl=%x ip-type: %d\n", tx_index,
						get_client_memptr(eth_client, eth_index)->eth_rt_hdl[tx_index].eth_rt_rule_hdl_v6_wan[v6_num], iptype);
				}
			}

		} /* end of for loop */

		free(rulesPtr);

		if (iptype == IPA_IP_v4)
		{
			get_client_memptr(eth_client, eth_index)->route_rule_set_v4 = true;
		}
		else
		{
			get_client_memptr(eth_client, eth_index)->route_rule_set_v6 = get_client_memptr(eth_client, eth_index)->ipv6_set;
		}
	}
	IPACM_LOG(IPACM_LOG_DEBUG, "Returning %d\n", ret);
	return ret;
}

uint32_t IPACM_Lan::get_u8_bitmap_from_tc(uint8_t traffic_class)
{
	if (traffic_class < 0 || traffic_class > 31)
	{
		return 0;
	}

	return (1 << traffic_class);
}

/*handle qos routing rules */
int IPACM_Lan::handle_qos_route_rule(uint8_t *client_mac, uint16_t client_vlan_id,
					ipa_ip_type iptype, list<qos_param_info>::iterator qos_param,
					uint32_t *ipv6_addr)
{
	struct ipa_ioc_add_rt_rule *rt_rule;
	struct ipa_rt_rule_add *rt_rule_entry;
	uint32_t tx_index;
	int eth_index;
	const int NUM = 1;
	qos_client_info new_client_info;
	uint8_t zero_mac_array[IPA_MAC_ADDR_SIZE] = { 0 };
	struct ipa_ioc_add_hdr_proc_ctx *hdr_proc_ctx_table = NULL;
	struct ipa_hdr_proc_ctx_add *hdr_proc_ctx = NULL;

	if(tx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "No rx properties registered for iface %s\n", dev_name);
		return IPACM_SUCCESS;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "Received mac_addr MAC %02x:%02x:%02x:%02x:%02x:%02x\n",
					 client_mac[0], client_mac[1], client_mac[2],
					 client_mac[3], client_mac[4], client_mac[5]);

	eth_index = get_eth_client_index(client_mac, client_vlan_id);
	if (eth_index == IPACM_INVALID_INDEX)
	{
		IPACM_LOG(IPACM_LOG_ERR, "eth client not found/attached \n");
		return IPACM_SUCCESS;
	}

	if (iptype==IPA_IP_v4) {
		IPACM_LOG(IPACM_LOG_DEBUG, "eth client index: %d, ip-type: %d, ipv4_set:%d \n", eth_index, iptype,
					 qos_param->route_rule_set_v4);
	} else {
		IPACM_LOG(IPACM_LOG_DEBUG, "eth client index: %d, ip-type: %d, ipv6_set:%d \n", eth_index, iptype,
					 qos_param->route_rule_set_v6);
	}
	/* Add default routing rules if not set yet */
	if ((iptype == IPA_IP_v4
			 && qos_param->route_rule_set_v4 == false)
			|| (iptype == IPA_IP_v6
		            && qos_param->route_rule_set_v6 == false
					))
	{
		if(IPACM_Iface::ipacmcfg->GetIPAVer() >= IPA_HW_None && IPACM_Iface::ipacmcfg->GetIPAVer() < IPA_HW_v4_0)
		{
			/* Add corresponding ipa_rm_resource_name of TX-endpoint up before IPV6 RT-rule set */
			IPACM_LOG(IPACM_LOG_DEBUG, "dev %s add producer dependency\n", dev_name);
			if (tx_prop != NULL)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "depend Got pipe %d rm index : %d \n", tx_prop->tx[0].dst_pipe, IPACM_Iface::ipacmcfg->ipa_client_rm_map_tbl[tx_prop->tx[0].dst_pipe]);
				IPACM_Iface::ipacmcfg->AddRmDepend(IPACM_Iface::ipacmcfg->ipa_client_rm_map_tbl[tx_prop->tx[0].dst_pipe],false);
			}
		}
		rt_rule = (struct ipa_ioc_add_rt_rule *)
			 calloc(1, sizeof(struct ipa_ioc_add_rt_rule) +
						NUM * sizeof(struct ipa_rt_rule_add));

		if (rt_rule == NULL)
		{
			perror("Error Locate ipa_ioc_add_rt_rule memory...\n");
			IPACM_LOG(IPACM_LOG_ERR, "Error Locate ipa_ioc_add_rt_rule memory...\n");
			return IPACM_FAILURE;
		}

		rt_rule->commit = false; /* Install all qos route rules together */
		rt_rule->num_rules = (uint8_t)NUM;
		rt_rule->ip = iptype;

		for (tx_index = 0; tx_index < iface_query->num_tx_props; tx_index++)
		{
			if (iptype != tx_prop->tx[tx_index].ip)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Tx:%d, ip-type: %d conflict ip-type: %d no RT-rule added\n",
					tx_index, tx_prop->tx[tx_index].ip, iptype);
				continue;
			}

			//adding tx property count check to differentiate between interfaces
			if (iface_query->num_tx_props > 2 && tx_prop->tx[tx_index].tc_bmap == 0)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Tx:%d with pipe tc 0x%x is not for qos traffic... skip and continue\n",
					tx_index, tx_prop->tx[tx_index].tc_bmap);
				continue;
			}

			IPACM_LOG(IPACM_LOG_DEBUG, "Pipe Tx:%d, ip-type: %d debug traffic class 0x%x bmap_tc 0x%x to be compared with pipe tc 0x%x\n",
					tx_index, tx_prop->tx[tx_index].ip, qos_param->traffic_class, get_u8_bitmap_from_tc(qos_param->traffic_class), tx_prop->tx[tx_index].tc_bmap);

			IPACM_LOG(IPACM_LOG_DEBUG, "Qos params, sport_start %d sport_end %d dport_start %d, dport_end %d, \n",
					 qos_param->ip_tup.sport_start, qos_param->ip_tup.sport_end, qos_param->ip_tup.dport_start, qos_param->ip_tup.dport_end);

			IPACM_LOG(IPACM_LOG_DEBUG, "Qos params, protocol %d, src_ip_addr 0x%x, dst_ip_addr 0x%x, dscp %d \n",
					 qos_param->ip_tup.protocol, qos_param->ip_tup.src_ip_addr, qos_param->ip_tup.dst_ip_addr, qos_param->dscp);
			IPACM_LOG(IPACM_LOG_ERR, "Qos params, src ipv6 addr: 0x%x:%x:%x:%x, dst ipv6 addr:0x%x:%x:%x:%x\n",
				qos_param->ip_tup.src_v6_ip_addr[0],
				qos_param->ip_tup.src_v6_ip_addr[1],
				qos_param->ip_tup.src_v6_ip_addr[2],
				qos_param->ip_tup.src_v6_ip_addr[3],
				qos_param->ip_tup.dst_v6_ip_addr[0],
				qos_param->ip_tup.dst_v6_ip_addr[1],
				qos_param->ip_tup.dst_v6_ip_addr[2],
				qos_param->ip_tup.dst_v6_ip_addr[3]);

			if ((iface_query->num_tx_props > 2) && !(tx_prop->tx[tx_index].tc_bmap & get_u8_bitmap_from_tc(qos_param->traffic_class)))
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Pipe Tx:%d, ip-type: %d conflicting traffic class 0x%x with pipe tc 0x%x\n",
					tx_index, tx_prop->tx[tx_index].ip, qos_param->traffic_class, tx_prop->tx[tx_index].tc_bmap);
				continue;
			}

			rt_rule_entry = &rt_rule->rules[0];
			rt_rule_entry->at_rear = false;

			if (iptype == IPA_IP_v4)
			{
				if (!get_client_memptr(eth_client, eth_index)->ipv4_header_set ||
					!get_client_memptr(eth_client, eth_index)->hdr_hdl_v4)
				{
					IPACM_LOG(IPACM_LOG_ERR, "Client v4 set %d hdl %d is not a valid v4 handle to install qos rule\n",
							   get_client_memptr(eth_client, eth_index)->ipv4_header_set,
							   get_client_memptr(eth_client, eth_index)->hdr_hdl_v4);
				}

				IPACM_LOG(IPACM_LOG_DEBUG, "client index(%d):ipv4 address: 0x%x\n", eth_index,
					get_client_memptr(eth_client, eth_index)->v4_addr);

				IPACM_LOG(IPACM_LOG_DEBUG, "client(%d): v4 header handle:(0x%x)\n",
					eth_index,
					get_client_memptr(eth_client, eth_index)->hdr_hdl_v4);
				strlcpy(rt_rule->rt_tbl_name,
					IPACM_Iface::ipacmcfg->rt_tbl_lan_v4.name,
					sizeof(rt_rule->rt_tbl_name));
				rt_rule->rt_tbl_name[IPA_RESOURCE_NAME_MAX - 1] = '\0';
				rt_rule_entry->rule.dst = tx_prop->tx[tx_index].dst_pipe;
				memcpy(&rt_rule_entry->rule.attrib,
					&tx_prop->tx[tx_index].attrib,
					sizeof(rt_rule_entry->rule.attrib));


				//Client ip is required to differentiate different clients, else hdr collision will happen
				rt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_DST_ADDR;
				rt_rule_entry->rule.attrib.u.v4.dst_addr = get_client_memptr(eth_client, eth_index)->v4_addr;
				rt_rule_entry->rule.attrib.u.v4.dst_addr_mask = 0xffffffff;

				if (IPACM_Iface::ipacmcfg->GetIPAVer() >= IPA_HW_v4_0)
				{
					rt_rule_entry->rule.hashable = true;
				}

				// IP Tuple
				if (qos_param->ip_tup.src_ip_addr)
				{
					rt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_SRC_ADDR;
					rt_rule_entry->rule.attrib.u.v4.src_addr = qos_param->ip_tup.src_ip_addr;
					rt_rule_entry->rule.attrib.u.v4.src_addr_mask = qos_param->ip_tup.src_sub_mask;
				}

				if (qos_param->ip_tup.dst_ip_addr)
				{
					if (qos_param->ip_tup.dst_ip_addr != get_client_memptr(eth_client, eth_index)->v4_addr)
					{
						IPACM_LOG(IPACM_LOG_ERR, "Mismatched destination qos ip addr 0x%x with client ip 0x%x\n", qos_param->ip_tup.dst_ip_addr, get_client_memptr(eth_client, eth_index)->v4_addr);
						return IPACM_SUCCESS;
					}
				}

				// If single port is provided
				if (qos_param->ip_tup.sport_start && (qos_param->ip_tup.sport_start == qos_param->ip_tup.sport_end))
				{
					rt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_SRC_PORT;
					rt_rule_entry->rule.attrib.src_port = qos_param->ip_tup.sport_start;
				}
				else if (qos_param->ip_tup.sport_start && qos_param->ip_tup.sport_end) // If port range is provided
				{
					rt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_SRC_PORT_RANGE;
					rt_rule_entry->rule.attrib.src_port_lo = qos_param->ip_tup.sport_start;
					rt_rule_entry->rule.attrib.src_port_hi = qos_param->ip_tup.sport_end;
				}

				// If single port is provided
				if (qos_param->ip_tup.dport_start && (qos_param->ip_tup.dport_start == qos_param->ip_tup.dport_end))
				{
					rt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_DST_PORT;
					rt_rule_entry->rule.attrib.dst_port = qos_param->ip_tup.dport_start;
				}
				else if (qos_param->ip_tup.dport_start && qos_param->ip_tup.dport_end)
				{
					rt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_DST_PORT_RANGE;
					rt_rule_entry->rule.attrib.dst_port_lo = qos_param->ip_tup.dport_start;
					rt_rule_entry->rule.attrib.dst_port_hi = qos_param->ip_tup.dport_end;
				}

				if (qos_param->ip_tup.protocol)
				{
					rt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_PROTOCOL;
					rt_rule_entry->rule.attrib.u.v4.protocol = qos_param->ip_tup.protocol;
				}

				if (qos_param->vlan_id)
				{
					rt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_DST_ADDR;
					rt_rule_entry->rule.attrib.u.v4.dst_addr = get_client_memptr(eth_client, eth_index)->v4_addr;
					rt_rule_entry->rule.attrib.u.v4.dst_addr_mask = 0xffffffff;
				}

				if (qos_param->dscp)
				{
					rt_rule_entry->rule.hashable = false;
					rt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_TOS_MASKED;
					rt_rule_entry->rule.attrib.tos_value = qos_param->dscp << 2;
					rt_rule_entry->rule.attrib.tos_mask = 0xFC;
				}

				if (qos_param->pcp)
				{
					IPACM_LOG(IPACM_LOG_ERR, "QOS param PCP no action from IPA \n");
				}

				if (qos_param->dscp_mark_val)
				{
					int size = sizeof(ipa_ioc_add_hdr_proc_ctx) + sizeof(ipa_hdr_proc_ctx_add);
					hdr_proc_ctx_table = (ipa_ioc_add_hdr_proc_ctx *)malloc(size);
					if (hdr_proc_ctx_table == NULL) {
						IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate memory for hdr_proc_ctx.\n");
						free(rt_rule);
						return IPACM_FAILURE;
					}
					memset(hdr_proc_ctx_table, 0, size);
					hdr_proc_ctx_table->commit = 1;
					hdr_proc_ctx_table->num_proc_ctxs = 1;
					hdr_proc_ctx = &hdr_proc_ctx_table->proc_ctx[0];
					hdr_proc_ctx->type = IPA_HDR_PROC_MARK_DSCP;

					hdr_proc_ctx->pdn_dscp_params.valid = 1;
					hdr_proc_ctx->pdn_dscp_params.dscp_val = qos_param->dscp_mark_val;

					hdr_proc_ctx->hdr_hdl = get_client_memptr(eth_client, eth_index)->hdr_hdl_v4;
					IPACM_LOG(IPACM_LOG_DEBUG, "hdr_proc_ctx->hdr_hdl v4 0x%x\n", hdr_proc_ctx->hdr_hdl);

					if (m_header.AddHeaderProcCtx(hdr_proc_ctx_table) == false ||
						hdr_proc_ctx_table->proc_ctx[0].status != 0) {
						IPACM_LOG(IPACM_LOG_ERR, "ioctl IPA_IOC_ADD_HDR_PROC_CTX for dscp marking failed: %d\n",
							hdr_proc_ctx_table->proc_ctx[0].status);
						free(hdr_proc_ctx_table);
						free(rt_rule);
						return IPACM_FAILURE;
					}
				}

				if (qos_param->dscp_mark_val)
				{
					rt_rule_entry->rule.hdr_proc_ctx_hdl = hdr_proc_ctx_table->proc_ctx[0].proc_ctx_hdl;
					IPACM_LOG(IPACM_LOG_DEBUG, "rt->hdr_proc_ctx_hdl v4 0x%x\n", rt_rule_entry->rule.hdr_proc_ctx_hdl);
				}
				else
				{
					rt_rule_entry->rule.hdr_hdl = get_client_memptr(eth_client, eth_index)->hdr_hdl_v4;
				}

				if (false == m_routing.AddRoutingRule(rt_rule))
				{
					IPACM_LOG(IPACM_LOG_ERR, "Routing rule addition failed!\n");
					free(rt_rule);
					return IPACM_FAILURE;
				}

				/* copy ipv4 RT hdl */
				memset(&new_client_info, 0 , sizeof(new_client_info));

				new_client_info.qos_rt_rule_hdl_v4 = rt_rule->rules[0].rt_rule_hdl;
				new_client_info.route_rule_set_v4 = true;
				new_client_info.v4_ip_addr = rt_rule_entry->rule.attrib.u.v4.dst_addr;
				new_client_info.dscp_hpc_hdl_v4 = rt_rule_entry->rule.hdr_proc_ctx_hdl;

				memcpy(new_client_info.mac, get_client_memptr(eth_client, eth_index)->mac, IPA_MAC_ADDR_SIZE);

				qos_param->qos_client_list.push_front(new_client_info);
				qos_param->client_cnt++;
				IPACM_LOG(IPACM_LOG_DEBUG, "tx:%d, rt rule hdl=%x ip-type: %d client cnt %d\n", tx_index,
					new_client_info.qos_rt_rule_hdl_v4, iptype, qos_param->client_cnt);
			}
			else
			{
				if (get_client_memptr(eth_client, eth_index)->ipv6_header_set &&
						get_client_memptr(eth_client, eth_index)->hdr_hdl_v6)
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "client(%d): v6 header handle:(0x%x)\n",
						eth_index,
						get_client_memptr(eth_client, eth_index)->hdr_hdl_v6);

					/*Copy same rule to v6 WAN RT TBL*/
					strlcpy(rt_rule->rt_tbl_name,
						IPACM_Iface::ipacmcfg->rt_tbl_wan_v6.name,
						sizeof(rt_rule->rt_tbl_name));
					rt_rule->rt_tbl_name[IPA_RESOURCE_NAME_MAX - 1] = '\0';
					/* Downlink traffic from Wan iface, directly through IPA */
					rt_rule_entry->rule.dst = tx_prop->tx[tx_index].dst_pipe;
					memcpy(&rt_rule_entry->rule.attrib,
						&tx_prop->tx[tx_index].attrib,
						sizeof(rt_rule_entry->rule.attrib));

					if (!ipv6_addr)
					{
						IPACM_LOG(IPACM_LOG_DEBUG, "NULL IPv6 addr received, cannot install.\n");
						free(rt_rule);
						return IPACM_FAILURE;
					}

					if (IPACM_Iface::ipacmcfg->GetIPAVer() >= IPA_HW_v4_0)
						rt_rule_entry->rule.hashable = true;
					if ((ipv6_addr[0] || ipv6_addr[1] || ipv6_addr[2] ||
						ipv6_addr[3]))
					{
						rt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_DST_ADDR;
						rt_rule_entry->rule.attrib.u.v6.dst_addr[0] =
							ipv6_addr[0];
						rt_rule_entry->rule.attrib.u.v6.dst_addr[1] =
							ipv6_addr[1];
						rt_rule_entry->rule.attrib.u.v6.dst_addr[2] =
							ipv6_addr[2];
						rt_rule_entry->rule.attrib.u.v6.dst_addr[3] =
							ipv6_addr[3];
						rt_rule_entry->rule.attrib.u.v6.dst_addr_mask[0] = 0xffffffff;
						rt_rule_entry->rule.attrib.u.v6.dst_addr_mask[1] = 0xffffffff;
						rt_rule_entry->rule.attrib.u.v6.dst_addr_mask[2] = 0xffffffff;
						rt_rule_entry->rule.attrib.u.v6.dst_addr_mask[3] = 0xffffffff;
					}

					// IP Tuple V6 params
					if (qos_param->ip_tup.src_v6_ip_addr[0] ||
						qos_param->ip_tup.src_v6_ip_addr[1])
					{
						rt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_SRC_ADDR;
						rt_rule_entry->rule.attrib.u.v6.src_addr[0] =
							qos_param->ip_tup.src_v6_ip_addr[0];
						rt_rule_entry->rule.attrib.u.v6.src_addr[1] =
							qos_param->ip_tup.src_v6_ip_addr[1];
						rt_rule_entry->rule.attrib.u.v6.src_addr[2] =
							qos_param->ip_tup.src_v6_ip_addr[2];
						rt_rule_entry->rule.attrib.u.v6.src_addr[3] =
							qos_param->ip_tup.src_v6_ip_addr[3];
						rt_rule_entry->rule.attrib.u.v6.src_addr_mask[0] =
							qos_param->ip_tup.src_v6_sub_mask[0];
						rt_rule_entry->rule.attrib.u.v6.src_addr_mask[1] =
							qos_param->ip_tup.src_v6_sub_mask[1];
						rt_rule_entry->rule.attrib.u.v6.src_addr_mask[2] =
							qos_param->ip_tup.src_v6_sub_mask[2];
						rt_rule_entry->rule.attrib.u.v6.src_addr_mask[3] =
							qos_param->ip_tup.src_v6_sub_mask[3];
					}

					if (qos_param->ip_tup.dst_v6_ip_addr[0] ||
						qos_param->ip_tup.dst_v6_ip_addr[1])
					{
						rt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_DST_ADDR;
						rt_rule_entry->rule.attrib.u.v6.dst_addr[0] =
							qos_param->ip_tup.dst_v6_ip_addr[0];
						rt_rule_entry->rule.attrib.u.v6.dst_addr[1] =
							qos_param->ip_tup.dst_v6_ip_addr[1];
						rt_rule_entry->rule.attrib.u.v6.dst_addr[2] =
							qos_param->ip_tup.dst_v6_ip_addr[2];
						rt_rule_entry->rule.attrib.u.v6.dst_addr[3] =
							qos_param->ip_tup.dst_v6_ip_addr[3];
						rt_rule_entry->rule.attrib.u.v6.dst_addr_mask[0] =
							qos_param->ip_tup.dst_v6_sub_mask[0];
						rt_rule_entry->rule.attrib.u.v6.dst_addr_mask[1] =
							qos_param->ip_tup.dst_v6_sub_mask[1];
						rt_rule_entry->rule.attrib.u.v6.dst_addr_mask[2] =
							qos_param->ip_tup.dst_v6_sub_mask[2];
						rt_rule_entry->rule.attrib.u.v6.dst_addr_mask[3] =
							qos_param->ip_tup.dst_v6_sub_mask[3];
					}

					// If single port is provided
					if (qos_param->ip_tup.sport_start &&
						(qos_param->ip_tup.sport_start == qos_param->ip_tup.sport_end))
					{
						rt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_SRC_PORT;
						rt_rule_entry->rule.attrib.src_port = qos_param->ip_tup.sport_start;
					}
					else if (qos_param->ip_tup.sport_start &&
						qos_param->ip_tup.sport_end) // If port range is provided
					{
						rt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_SRC_PORT_RANGE;
						rt_rule_entry->rule.attrib.src_port_lo = qos_param->ip_tup.sport_start;
						rt_rule_entry->rule.attrib.src_port_hi = qos_param->ip_tup.sport_end;
					}

					// If single port is provided
					if (qos_param->ip_tup.dport_start &&
						(qos_param->ip_tup.dport_start == qos_param->ip_tup.dport_end))
					{
						rt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_DST_PORT;
						rt_rule_entry->rule.attrib.dst_port = qos_param->ip_tup.dport_start;
					}
					else if (qos_param->ip_tup.dport_start && qos_param->ip_tup.dport_end)
					{
						rt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_DST_PORT_RANGE;
						rt_rule_entry->rule.attrib.dst_port_lo = qos_param->ip_tup.dport_start;
						rt_rule_entry->rule.attrib.dst_port_hi = qos_param->ip_tup.dport_end;
					}

					if (qos_param->vlan_id)
					{
						rt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_DST_ADDR;
						rt_rule_entry->rule.attrib.u.v6.dst_addr[0] =
							ipv6_addr[0];
						rt_rule_entry->rule.attrib.u.v6.dst_addr[1] =
							ipv6_addr[1];
						rt_rule_entry->rule.attrib.u.v6.dst_addr[2] =
							ipv6_addr[2];
						rt_rule_entry->rule.attrib.u.v6.dst_addr[3] =
							ipv6_addr[3];
						rt_rule_entry->rule.attrib.u.v6.dst_addr_mask[0] = 0xffffffff;
						rt_rule_entry->rule.attrib.u.v6.dst_addr_mask[1] = 0xffffffff;
						rt_rule_entry->rule.attrib.u.v6.dst_addr_mask[2] = 0xffffffff;
						rt_rule_entry->rule.attrib.u.v6.dst_addr_mask[3] = 0xffffffff;
					}

					if (qos_param->dscp)
					{
						rt_rule_entry->rule.hashable = false;
						rt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_TOS_MASKED;
						rt_rule_entry->rule.attrib.tos_value = qos_param->dscp << 2;
						rt_rule_entry->rule.attrib.tos_mask = 0xFC;
					}

					if (qos_param->pcp)
					{
						IPACM_LOG(IPACM_LOG_ERR, "QOS param PCP no v6 route rule action from IPA \n");
					}

					if (qos_param->dscp_mark_val)
					{
						int size = sizeof(ipa_ioc_add_hdr_proc_ctx) + sizeof(ipa_hdr_proc_ctx_add);
						hdr_proc_ctx_table = (ipa_ioc_add_hdr_proc_ctx *)malloc(size);
						if (hdr_proc_ctx_table == NULL) {
							IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate memory for hdr_proc_ctx.\n");
							free(rt_rule);
							return IPACM_FAILURE;
						}
						memset(hdr_proc_ctx_table, 0, size);
						hdr_proc_ctx_table->commit = 1;
						hdr_proc_ctx_table->num_proc_ctxs = 1;
						hdr_proc_ctx = &hdr_proc_ctx_table->proc_ctx[0];
						hdr_proc_ctx->type = IPA_HDR_PROC_MARK_DSCP;

						hdr_proc_ctx->pdn_dscp_params.valid = 1;
						hdr_proc_ctx->pdn_dscp_params.dscp_val = qos_param->dscp_mark_val;

						hdr_proc_ctx->hdr_hdl = get_client_memptr(eth_client, eth_index)->hdr_hdl_v6;
						IPACM_LOG(IPACM_LOG_DEBUG, "hdr_proc_ctx->hdr_hdl v6 0x%x\n", hdr_proc_ctx->hdr_hdl);

						if (m_header.AddHeaderProcCtx(hdr_proc_ctx_table) == false ||
							hdr_proc_ctx_table->proc_ctx[0].status != 0) {
							IPACM_LOG(IPACM_LOG_ERR, "ioctl IPA_IOC_ADD_HDR_PROC_CTX for v6 dscp marking failed: %d\n",
								hdr_proc_ctx_table->proc_ctx[0].status);
							free(hdr_proc_ctx_table);
							free(rt_rule);
							return IPACM_FAILURE;
						}
					}

					if (qos_param->dscp_mark_val)
					{
						rt_rule_entry->rule.hdr_proc_ctx_hdl = hdr_proc_ctx_table->proc_ctx[0].proc_ctx_hdl;
						IPACM_LOG(IPACM_LOG_DEBUG, "rt->hdr_proc_ctx_hdl v6 0x%x\n", rt_rule_entry->rule.hdr_proc_ctx_hdl);
					}
					else
					{
						rt_rule_entry->rule.hdr_hdl = get_client_memptr(eth_client, eth_index)->hdr_hdl_v6;
					}

					if (false == m_routing.AddRoutingRule(rt_rule))
					{
						IPACM_LOG(IPACM_LOG_ERR, "Routing rule addition failed!\n");
						free(rt_rule);
						return IPACM_FAILURE;
					}

					new_client_info.qos_rt_rule_hdl_v6 = rt_rule->rules[0].rt_rule_hdl;
					new_client_info.route_rule_set_v6 = true;
					new_client_info.dscp_hpc_hdl_v6 = rt_rule_entry->rule.hdr_proc_ctx_hdl;

					new_client_info.v6_ip_addr[0] =
						rt_rule_entry->rule.attrib.u.v6.dst_addr[0];
					new_client_info.v6_ip_addr[1] =
						rt_rule_entry->rule.attrib.u.v6.dst_addr[1];
					new_client_info.v6_ip_addr[2] =
						rt_rule_entry->rule.attrib.u.v6.dst_addr[2];
					new_client_info.v6_ip_addr[3] =
						rt_rule_entry->rule.attrib.u.v6.dst_addr[3];

					memcpy(new_client_info.mac,
						get_client_memptr(eth_client, eth_index)->mac,
						IPA_MAC_ADDR_SIZE);
					qos_param->qos_client_list.push_front(new_client_info);
					qos_param->client_cnt++;
					IPACM_LOG(IPACM_LOG_DEBUG, "tx:%d, rt hdl=%x ip-type: %d, client_cnt:%d\n",
						tx_index, new_client_info.qos_rt_rule_hdl_v6, iptype,
						qos_param->client_cnt);
				}
			}
		} /* end of for loop */

		free(rt_rule);
	}
	return IPACM_SUCCESS;
}

/* handle per client stats support with Qos for v2 */
int IPACM_Lan::handle_qos_route_rule_ext_v2(uint8_t *client_mac,
	uint16_t client_vlan_id, ipa_ip_type iptype,
	list<qos_param_info>::iterator qos_param, uint32_t *ipv6_addr)
{
	struct ipa_ioc_add_rt_rule_ext_v2 *rt_rule;
	struct ipa_rt_rule_add_ext_v2 *rt_rule_entry;
	uint32_t tx_index;
	int eth_index;
	const int NUM = 1;
	qos_client_info new_client_info;
	uint8_t zero_mac_array[IPA_MAC_ADDR_SIZE] = { 0 };
	int v6_num = 0;
	uint64_t rules, size = 0;
	struct ipa_ioc_add_hdr_proc_ctx *hdr_proc_ctx_table = NULL;
	struct ipa_hdr_proc_ctx_add *hdr_proc_ctx = NULL;

	if(tx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "No rx properties registered for iface %s\n", dev_name);
		return IPACM_SUCCESS;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "Received mac_addr MAC %02x:%02x:%02x:%02x:%02x:%02x\n",
					 client_mac[0], client_mac[1], client_mac[2],
					 client_mac[3], client_mac[4], client_mac[5]);

	eth_index = get_eth_client_index(client_mac, client_vlan_id);
	if (eth_index == IPACM_INVALID_INDEX)
	{
		IPACM_LOG(IPACM_LOG_ERR, "eth client not found/attached \n");
		return IPACM_SUCCESS;
	}

	if (iptype==IPA_IP_v4) {
		IPACM_LOG(IPACM_LOG_DEBUG, "eth client index: %d, ip-type: %d, ipv4_set:%d \n",
			eth_index, iptype, qos_param->route_rule_set_v4);
	} else {
		IPACM_LOG(IPACM_LOG_DEBUG, "eth client index: %d, ip-type: %d, ipv6_set:%d \n",
			eth_index, iptype, qos_param->route_rule_set_v6);
	}
	/* Add default routing rules if not set yet */
	if ((iptype == IPA_IP_v4
			 && qos_param->route_rule_set_v4 == false)
			|| (iptype == IPA_IP_v6
		            && qos_param->route_rule_set_v6 == false
					))
	{
		if(IPACM_Iface::ipacmcfg->GetIPAVer() >=
			IPA_HW_None && IPACM_Iface::ipacmcfg->GetIPAVer() < IPA_HW_v4_0)
		{
			/* Add corresponding ipa_rm_resource_name of TX-endpoint up
			   before IPV6 RT-rule set */
			IPACM_LOG(IPACM_LOG_DEBUG, "dev %s add producer dependency\n", dev_name);
			if (tx_prop != NULL)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "depend Got pipe %d rm index : %d \n",
				tx_prop->tx[0].dst_pipe,
				IPACM_Iface::ipacmcfg->ipa_client_rm_map_tbl[tx_prop->tx[0].dst_pipe]);
				IPACM_Iface::ipacmcfg->AddRmDepend(
				IPACM_Iface::ipacmcfg->ipa_client_rm_map_tbl[tx_prop->tx[0].dst_pipe],false);
			}
		}
		rt_rule = (struct ipa_ioc_add_rt_rule_ext_v2 *)
			 calloc(1, sizeof(struct ipa_ioc_add_rt_rule_ext_v2));

		if (rt_rule == NULL)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Error Locate ipa_ioc_add_rt_rule memory...\n");
			return IPACM_FAILURE;
		}

		rt_rule->rules = (uintptr_t)calloc(NUM, sizeof(struct ipa_rt_rule_add_ext_v2));
		if (!rt_rule->rules) {
			IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate memory.\n");
			free(rt_rule);
			return IPACM_FAILURE;
		}
		rt_rule->rule_add_ext_size = sizeof(struct ipa_rt_rule_add_ext_v2);

		rt_rule->commit = false; /* Install all qos route rules together */
		rt_rule->num_rules = (uint8_t)NUM;
		rt_rule->ip = iptype;

		for (tx_index = 0; tx_index < iface_query->num_tx_props; tx_index++)
		{
			if (iptype != tx_prop->tx[tx_index].ip)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Tx:%d, ip-type: %d conflict ip-type: %d no RT-rule"
				" added\n", tx_index, tx_prop->tx[tx_index].ip, iptype);
				continue;
			}

			//adding tx property count check to differentiate between interfaces
			if (iface_query->num_tx_props > 2 && tx_prop->tx[tx_index].tc_bmap == 0)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Tx:%d with pipe tc 0x%x is not for qos traffic... skip and continue\n",
					tx_index, tx_prop->tx[tx_index].tc_bmap);
				continue;
			}

			IPACM_LOG(IPACM_LOG_DEBUG, "Pipe Tx:%d, ip-type: %d debug traffic class 0x%x "
					"bmap_tc 0x%x to be compared with pipe tc 0x%x\n",
					tx_index, tx_prop->tx[tx_index].ip,
					qos_param->traffic_class,
					get_u8_bitmap_from_tc(qos_param->traffic_class),
					tx_prop->tx[tx_index].tc_bmap);

			IPACM_LOG(IPACM_LOG_DEBUG, "Qos params, sport_start %d sport_end %d dport_start %d"
				", dport_end %d, \n", qos_param->ip_tup.sport_start,
				qos_param->ip_tup.sport_end, qos_param->ip_tup.dport_start,
				qos_param->ip_tup.dport_end);

			IPACM_LOG(IPACM_LOG_DEBUG, "Qos params, protocol %d, src_ip_addr 0x%x, dst_ip_addr"
				" 0x%x , dscp %d\n", qos_param->ip_tup.protocol,
				qos_param->ip_tup.src_ip_addr, qos_param->ip_tup.dst_ip_addr, qos_param->dscp);

			IPACM_LOG(IPACM_LOG_ERR, "Qos params, src ipv6 addr: 0x%x:%x:%x:%x, dst ipv6 addr:0x%x:%x:%x:%x\n",
				qos_param->ip_tup.src_v6_ip_addr[0],
				qos_param->ip_tup.src_v6_ip_addr[1],
				qos_param->ip_tup.src_v6_ip_addr[2],
				qos_param->ip_tup.src_v6_ip_addr[3],
				qos_param->ip_tup.dst_v6_ip_addr[0],
				qos_param->ip_tup.dst_v6_ip_addr[1],
				qos_param->ip_tup.dst_v6_ip_addr[2],
				qos_param->ip_tup.dst_v6_ip_addr[3]);

			if ((iface_query->num_tx_props > 2) && !(tx_prop->tx[tx_index].tc_bmap &
				get_u8_bitmap_from_tc(qos_param->traffic_class)))
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Pipe Tx:%d, ip-type: %d conflicting traffic class "
					"0x%x with pipe tc 0x%x\n", tx_index,
					tx_prop->tx[tx_index].ip, qos_param->traffic_class,
					tx_prop->tx[tx_index].tc_bmap);
				continue;
			}

			rules = rt_rule->rules;
			rt_rule_entry = (struct ipa_rt_rule_add_ext_v2 *)rules;
			rt_rule_entry->at_rear = false;

			if (iptype == IPA_IP_v4)
			{
				if (!get_client_memptr(eth_client, eth_index)->ipv4_header_set ||
					!get_client_memptr(eth_client, eth_index)->hdr_hdl_v4)
				{
					IPACM_LOG(IPACM_LOG_ERR, "Client v4 set %d hdl %d is not a valid v4 handle to install qos rule\n",
							   get_client_memptr(eth_client, eth_index)->ipv4_header_set,
							   get_client_memptr(eth_client, eth_index)->hdr_hdl_v4);
				}

				IPACM_LOG(IPACM_LOG_DEBUG, "client index(%d):ipv4 address: 0x%x\n", eth_index,
					get_client_memptr(eth_client, eth_index)->v4_addr);

				IPACM_LOG(IPACM_LOG_DEBUG, "client(%d): v4 header handle:(0x%x)\n",
					eth_index,
					get_client_memptr(eth_client, eth_index)->hdr_hdl_v4);
				strlcpy(rt_rule->rt_tbl_name,
					IPACM_Iface::ipacmcfg->rt_tbl_lan_v4.name,
					sizeof(rt_rule->rt_tbl_name));
				rt_rule->rt_tbl_name[IPA_RESOURCE_NAME_MAX - 1] = '\0';
				rt_rule_entry->rule.dst = tx_prop->tx[tx_index].dst_pipe;
				memcpy(&rt_rule_entry->rule.attrib,
					&tx_prop->tx[tx_index].attrib,
					sizeof(rt_rule_entry->rule.attrib));
				if (IPACM_Iface::ipacmcfg->GetIPAVer() >= IPA_HW_v4_0)
				{
					rt_rule_entry->rule.hashable = true;
				}
				rt_rule_entry->rule.enable_stats = true;
				rt_rule_entry->rule.cnt_idx =
					get_client_memptr(eth_client, eth_index)->dl_cnt_idx;
				IPACM_LOG(IPACM_LOG_DEBUG, "eth_client dl index (%d) \n", rt_rule_entry->rule.cnt_idx);

				//Client ip is required to differentiate different clients, else hdr collision will happen
				rt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_DST_ADDR;
				rt_rule_entry->rule.attrib.u.v4.dst_addr =
					get_client_memptr(eth_client, eth_index)->v4_addr;
				rt_rule_entry->rule.attrib.u.v4.dst_addr_mask = 0xffffffff;

				// IP Tuple
				if (qos_param->ip_tup.src_ip_addr)
				{
					rt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_SRC_ADDR;
					rt_rule_entry->rule.attrib.u.v4.src_addr =
						qos_param->ip_tup.src_ip_addr;
					rt_rule_entry->rule.attrib.u.v4.src_addr_mask =
						qos_param->ip_tup.src_sub_mask;
				}

				if (qos_param->ip_tup.dst_ip_addr)
				{
					if (qos_param->ip_tup.dst_ip_addr !=
						get_client_memptr(eth_client, eth_index)->v4_addr)
					{
						IPACM_LOG(IPACM_LOG_ERR, "Mismatched destination qos ip addr 0x%x with "
						"client ip 0x%x\n", qos_param->ip_tup.dst_ip_addr,
						get_client_memptr(eth_client, eth_index)->v4_addr);
						return IPACM_SUCCESS;
					}
				}

				// If single port is provided
				if (qos_param->ip_tup.sport_start &&
					(qos_param->ip_tup.sport_start == qos_param->ip_tup.sport_end))
				{
					rt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_SRC_PORT;
					rt_rule_entry->rule.attrib.src_port = qos_param->ip_tup.sport_start;
				}
				// If port range is provided
				else if (qos_param->ip_tup.sport_start && qos_param->ip_tup.sport_end)
				{
					rt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_SRC_PORT_RANGE;
					rt_rule_entry->rule.attrib.src_port_lo = qos_param->ip_tup.sport_start;
					rt_rule_entry->rule.attrib.src_port_hi = qos_param->ip_tup.sport_end;
				}

				// If single port is provided
				if (qos_param->ip_tup.dport_start &&
					(qos_param->ip_tup.dport_start == qos_param->ip_tup.dport_end))
				{
					rt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_DST_PORT;
					rt_rule_entry->rule.attrib.dst_port = qos_param->ip_tup.dport_start;
				}
				else if (qos_param->ip_tup.dport_start && qos_param->ip_tup.dport_end)
				{
					rt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_DST_PORT_RANGE;
					rt_rule_entry->rule.attrib.dst_port_lo = qos_param->ip_tup.dport_start;
					rt_rule_entry->rule.attrib.dst_port_hi = qos_param->ip_tup.dport_end;
				}

				if (qos_param->ip_tup.protocol)
				{
					rt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_PROTOCOL;
					rt_rule_entry->rule.attrib.u.v4.protocol = qos_param->ip_tup.protocol;
				}

				if (qos_param->vlan_id)
				{
					rt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_DST_ADDR;
					rt_rule_entry->rule.attrib.u.v4.dst_addr =
						get_client_memptr(eth_client, eth_index)->v4_addr;
					rt_rule_entry->rule.attrib.u.v4.dst_addr_mask = 0xffffffff;
				}

				if (qos_param->dscp)
				{
					rt_rule_entry->rule.hashable = false;
					rt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_TOS_MASKED;
					rt_rule_entry->rule.attrib.tos_value = qos_param->dscp << 2;
					rt_rule_entry->rule.attrib.tos_mask = 0xFC;
				}

				if (qos_param->pcp)
				{
					IPACM_LOG(IPACM_LOG_ERR, "QOS param PCP no action from IPA \n");
				}

				if (qos_param->dscp_mark_val)
				{
					int size = sizeof(ipa_ioc_add_hdr_proc_ctx) + sizeof(ipa_hdr_proc_ctx_add);
					hdr_proc_ctx_table = (ipa_ioc_add_hdr_proc_ctx *)malloc(size);
					if (hdr_proc_ctx_table == NULL) {
						IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate memory for hdr_proc_ctx.\n");
						free(rt_rule);
						return IPACM_FAILURE;
					}
					memset(hdr_proc_ctx_table, 0, size);
					hdr_proc_ctx_table->commit = 1;
					hdr_proc_ctx_table->num_proc_ctxs = 1;
					hdr_proc_ctx = &hdr_proc_ctx_table->proc_ctx[0];
					hdr_proc_ctx->type = IPA_HDR_PROC_MARK_DSCP;

					hdr_proc_ctx->pdn_dscp_params.valid = 1;
					hdr_proc_ctx->pdn_dscp_params.dscp_val = qos_param->dscp_mark_val;

					hdr_proc_ctx->hdr_hdl = get_client_memptr(eth_client, eth_index)->hdr_hdl_v4;
					IPACM_LOG(IPACM_LOG_DEBUG, "hdr_proc_ctx->hdr_hdl v4 0x%x\n", hdr_proc_ctx->hdr_hdl);

					if (m_header.AddHeaderProcCtx(hdr_proc_ctx_table) == false ||
						hdr_proc_ctx_table->proc_ctx[0].status != 0) {
						IPACM_LOG(IPACM_LOG_ERR, "ioctl IPA_IOC_ADD_HDR_PROC_CTX for dscp marking failed: %d\n",
							hdr_proc_ctx_table->proc_ctx[0].status);
						free(hdr_proc_ctx_table);
						free(rt_rule);
						return IPACM_FAILURE;
					}
				}

				if (qos_param->dscp_mark_val)
				{
					rt_rule_entry->rule.hdr_proc_ctx_hdl = hdr_proc_ctx_table->proc_ctx[0].proc_ctx_hdl;
					IPACM_LOG(IPACM_LOG_DEBUG, "rt->hdr_proc_ctx_hdl v4 0x%x\n", rt_rule_entry->rule.hdr_proc_ctx_hdl);
				}
				else
				{
					rt_rule_entry->rule.hdr_hdl = get_client_memptr(eth_client, eth_index)->hdr_hdl_v4;
					IPACM_LOG(IPACM_LOG_DEBUG, "rt->hdr_hdl v4 0x%x\n", rt_rule_entry->rule.hdr_hdl);
				}

				if (false == m_routing.AddRoutingRuleExt_v2(rt_rule))
				{
					IPACM_LOG(IPACM_LOG_ERR, "Routing rule addition failed!\n");
					free((void*)rt_rule->rules);
					free(rt_rule);
					return IPACM_FAILURE;
				}

				/* copy ipv4 RT hdl */
				memset(&new_client_info, 0 , sizeof(new_client_info));

				new_client_info.qos_rt_rule_hdl_v4 = ((struct ipa_rt_rule_add_ext_v2 *)rt_rule->rules)[0].rt_rule_hdl;
				new_client_info.route_rule_set_v4 = true;
				new_client_info.v4_ip_addr = rt_rule_entry->rule.attrib.u.v4.dst_addr;
				new_client_info.dscp_hpc_hdl_v4 = rt_rule_entry->rule.hdr_proc_ctx_hdl;

				memcpy(new_client_info.mac,
					get_client_memptr(eth_client, eth_index)->mac, IPA_MAC_ADDR_SIZE);

				qos_param->qos_client_list.push_front(new_client_info);
				qos_param->client_cnt++;
				IPACM_LOG(IPACM_LOG_DEBUG, "tx:%d, rt rule hdl=%x ip-type: %d client cnt %d\n",
					tx_index, new_client_info.qos_rt_rule_hdl_v4, iptype,
					qos_param->client_cnt);
			}
			else
			{
				if (get_client_memptr(eth_client, eth_index)->ipv6_header_set &&
						get_client_memptr(eth_client, eth_index)->hdr_hdl_v6)
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "client(%d): v6 header handle:(0x%x)\n",
						eth_index,
						get_client_memptr(eth_client, eth_index)->hdr_hdl_v6);

					/*Copy same rule to v6 WAN RT TBL*/
					strlcpy(rt_rule->rt_tbl_name,
						IPACM_Iface::ipacmcfg->rt_tbl_wan_v6.name,
						sizeof(rt_rule->rt_tbl_name));
					rt_rule->rt_tbl_name[IPA_RESOURCE_NAME_MAX - 1] = '\0';
					/* Downlink traffic from Wan iface, directly through IPA */
					rt_rule_entry->rule.dst = tx_prop->tx[tx_index].dst_pipe;
					memcpy(&rt_rule_entry->rule.attrib,
						&tx_prop->tx[tx_index].attrib,
						sizeof(rt_rule_entry->rule.attrib));
					if (IPACM_Iface::ipacmcfg->GetIPAVer() >= IPA_HW_v4_0)
						rt_rule_entry->rule.hashable = true;
					rt_rule_entry->rule.enable_stats = true;
					rt_rule_entry->rule.cnt_idx =
						get_client_memptr(eth_client, eth_index)->dl_cnt_idx;
					IPACM_LOG(IPACM_LOG_DEBUG, "eth_client v6 dl index (%d) \n", rt_rule_entry->rule.cnt_idx);

					if (!ipv6_addr)
					{
						IPACM_LOG(IPACM_LOG_DEBUG, "NULL IPv6 addr received, cannot install.\n");
						free((void*)rt_rule->rules);
						free(rt_rule);
						return IPACM_FAILURE;
					}

					if ((ipv6_addr[0] || ipv6_addr[1] || ipv6_addr[2] ||
						ipv6_addr[3]))
					{
						rt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_DST_ADDR;
						rt_rule_entry->rule.attrib.u.v6.dst_addr[0] =
							ipv6_addr[0];
						rt_rule_entry->rule.attrib.u.v6.dst_addr[1] =
							ipv6_addr[1];
						rt_rule_entry->rule.attrib.u.v6.dst_addr[2] =
							ipv6_addr[2];
						rt_rule_entry->rule.attrib.u.v6.dst_addr[3] =
							ipv6_addr[3];
						rt_rule_entry->rule.attrib.u.v6.dst_addr_mask[0] = 0xffffffff;
						rt_rule_entry->rule.attrib.u.v6.dst_addr_mask[1] = 0xffffffff;
						rt_rule_entry->rule.attrib.u.v6.dst_addr_mask[2] = 0xffffffff;
						rt_rule_entry->rule.attrib.u.v6.dst_addr_mask[3] = 0xffffffff;
					}

					// IP Tuple V6 params
					if (qos_param->ip_tup.src_v6_ip_addr[0] ||
						qos_param->ip_tup.src_v6_ip_addr[1])
					{
						rt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_SRC_ADDR;
						rt_rule_entry->rule.attrib.u.v6.src_addr[0] =
							qos_param->ip_tup.src_v6_ip_addr[0];
						rt_rule_entry->rule.attrib.u.v6.src_addr[1] =
							qos_param->ip_tup.src_v6_ip_addr[1];
						rt_rule_entry->rule.attrib.u.v6.src_addr[2] =
							qos_param->ip_tup.src_v6_ip_addr[2];
						rt_rule_entry->rule.attrib.u.v6.src_addr[3] =
							qos_param->ip_tup.src_v6_ip_addr[3];
						rt_rule_entry->rule.attrib.u.v6.src_addr_mask[0] =
							qos_param->ip_tup.src_v6_sub_mask[0];
						rt_rule_entry->rule.attrib.u.v6.src_addr_mask[1] =
							qos_param->ip_tup.src_v6_sub_mask[1];
						rt_rule_entry->rule.attrib.u.v6.src_addr_mask[2] =
							qos_param->ip_tup.src_v6_sub_mask[2];
						rt_rule_entry->rule.attrib.u.v6.src_addr_mask[3] =
							qos_param->ip_tup.src_v6_sub_mask[3];
					}

					if (qos_param->ip_tup.dst_v6_ip_addr[0] ||
						qos_param->ip_tup.dst_v6_ip_addr[1])
					{
						rt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_DST_ADDR;
						rt_rule_entry->rule.attrib.u.v6.dst_addr[0] =
							qos_param->ip_tup.dst_v6_ip_addr[0];
						rt_rule_entry->rule.attrib.u.v6.dst_addr[1] =
							qos_param->ip_tup.dst_v6_ip_addr[1];
						rt_rule_entry->rule.attrib.u.v6.dst_addr[2] =
							qos_param->ip_tup.dst_v6_ip_addr[2];
						rt_rule_entry->rule.attrib.u.v6.dst_addr[3] =
							qos_param->ip_tup.dst_v6_ip_addr[3];
						rt_rule_entry->rule.attrib.u.v6.dst_addr_mask[0] =
							qos_param->ip_tup.dst_v6_sub_mask[0];
						rt_rule_entry->rule.attrib.u.v6.dst_addr_mask[1] =
							qos_param->ip_tup.dst_v6_sub_mask[1];
						rt_rule_entry->rule.attrib.u.v6.dst_addr_mask[2] =
							qos_param->ip_tup.dst_v6_sub_mask[2];
						rt_rule_entry->rule.attrib.u.v6.dst_addr_mask[3] =
							qos_param->ip_tup.dst_v6_sub_mask[3];
					}

					// If single port is provided
					if (qos_param->ip_tup.sport_start &&
						(qos_param->ip_tup.sport_start == qos_param->ip_tup.sport_end))
					{
						rt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_SRC_PORT;
						rt_rule_entry->rule.attrib.src_port = qos_param->ip_tup.sport_start;
					}
					else if (qos_param->ip_tup.sport_start &&
						qos_param->ip_tup.sport_end) // If port range is provided
					{
						rt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_SRC_PORT_RANGE;
						rt_rule_entry->rule.attrib.src_port_lo = qos_param->ip_tup.sport_start;
						rt_rule_entry->rule.attrib.src_port_hi = qos_param->ip_tup.sport_end;
					}

					// If single port is provided
					if (qos_param->ip_tup.dport_start &&
						(qos_param->ip_tup.dport_start == qos_param->ip_tup.dport_end))
					{
						rt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_DST_PORT;
						rt_rule_entry->rule.attrib.dst_port = qos_param->ip_tup.dport_start;
					}
					else if (qos_param->ip_tup.dport_start && qos_param->ip_tup.dport_end)
					{
						rt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_DST_PORT_RANGE;
						rt_rule_entry->rule.attrib.dst_port_lo = qos_param->ip_tup.dport_start;
						rt_rule_entry->rule.attrib.dst_port_hi = qos_param->ip_tup.dport_end;
					}

					if (qos_param->vlan_id)
					{
						rt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_DST_ADDR;
						rt_rule_entry->rule.attrib.u.v6.dst_addr[0] =
							ipv6_addr[0];
						rt_rule_entry->rule.attrib.u.v6.dst_addr[1] =
							ipv6_addr[1];
						rt_rule_entry->rule.attrib.u.v6.dst_addr[2] =
							ipv6_addr[2];
						rt_rule_entry->rule.attrib.u.v6.dst_addr[3] =
							ipv6_addr[3];
						rt_rule_entry->rule.attrib.u.v6.dst_addr_mask[0] = 0xffffffff;
						rt_rule_entry->rule.attrib.u.v6.dst_addr_mask[1] = 0xffffffff;
						rt_rule_entry->rule.attrib.u.v6.dst_addr_mask[2] = 0xffffffff;
						rt_rule_entry->rule.attrib.u.v6.dst_addr_mask[3] = 0xffffffff;
					}

					if (qos_param->dscp)
					{
						rt_rule_entry->rule.hashable = false;
						rt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_TOS_MASKED;
						rt_rule_entry->rule.attrib.tos_value = qos_param->dscp << 2;
						rt_rule_entry->rule.attrib.tos_mask = 0xFC;
					}

					if (qos_param->pcp)
					{
						IPACM_LOG(IPACM_LOG_ERR, "QOS param PCP no v6 route rule action from IPA \n");
					}

					if (qos_param->dscp_mark_val)
					{
						int size = sizeof(ipa_ioc_add_hdr_proc_ctx) + sizeof(ipa_hdr_proc_ctx_add);
						hdr_proc_ctx_table = (ipa_ioc_add_hdr_proc_ctx *)malloc(size);
						if (hdr_proc_ctx_table == NULL) {
							IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate memory for hdr_proc_ctx.\n");
							free(rt_rule);
							return IPACM_FAILURE;
						}
						memset(hdr_proc_ctx_table, 0, size);
						hdr_proc_ctx_table->commit = 1;
						hdr_proc_ctx_table->num_proc_ctxs = 1;
						hdr_proc_ctx = &hdr_proc_ctx_table->proc_ctx[0];
						hdr_proc_ctx->type = IPA_HDR_PROC_MARK_DSCP;

						hdr_proc_ctx->pdn_dscp_params.valid = 1;
						hdr_proc_ctx->pdn_dscp_params.dscp_val = qos_param->dscp_mark_val;

						hdr_proc_ctx->hdr_hdl = get_client_memptr(eth_client, eth_index)->hdr_hdl_v6;
						IPACM_LOG(IPACM_LOG_DEBUG, "hdr_proc_ctx->hdr_hdl v6 0x%x\n", hdr_proc_ctx->hdr_hdl);

						if (m_header.AddHeaderProcCtx(hdr_proc_ctx_table) == false ||
							hdr_proc_ctx_table->proc_ctx[0].status != 0) {
							IPACM_LOG(IPACM_LOG_ERR, "ioctl IPA_IOC_ADD_HDR_PROC_CTX for v6 dscp marking failed: %d\n",
								hdr_proc_ctx_table->proc_ctx[0].status);
							free(hdr_proc_ctx_table);
							free(rt_rule);
							return IPACM_FAILURE;
						}
					}

					if (qos_param->dscp_mark_val)
					{
						rt_rule_entry->rule.hdr_proc_ctx_hdl = hdr_proc_ctx_table->proc_ctx[0].proc_ctx_hdl;
						IPACM_LOG(IPACM_LOG_DEBUG, "rt->hdr_proc_ctx_hdl v6 0x%x\n", rt_rule_entry->rule.hdr_proc_ctx_hdl);
					}
					else
					{
						rt_rule_entry->rule.hdr_hdl = get_client_memptr(eth_client, eth_index)->hdr_hdl_v6;
					}

					if (false == m_routing.AddRoutingRuleExt_v2(rt_rule))
					{
						IPACM_LOG(IPACM_LOG_ERR, "Routing rule addition failed!\n");
						free((void*)rt_rule->rules);
						free(rt_rule);
						return IPACM_FAILURE;
					}

					new_client_info.qos_rt_rule_hdl_v6 = ((struct ipa_rt_rule_add_ext_v2 *)rt_rule->rules)[0].rt_rule_hdl;
					new_client_info.route_rule_set_v6 = true;
					new_client_info.dscp_hpc_hdl_v6 = rt_rule_entry->rule.hdr_proc_ctx_hdl;

					new_client_info.v6_ip_addr[0] =
						rt_rule_entry->rule.attrib.u.v6.dst_addr[0];
					new_client_info.v6_ip_addr[1] =
						rt_rule_entry->rule.attrib.u.v6.dst_addr[1];
					new_client_info.v6_ip_addr[2] =
						rt_rule_entry->rule.attrib.u.v6.dst_addr[2];
					new_client_info.v6_ip_addr[3] =
						rt_rule_entry->rule.attrib.u.v6.dst_addr[3];

					memcpy(new_client_info.mac,
						get_client_memptr(eth_client, eth_index)->mac,
						IPA_MAC_ADDR_SIZE);

					IPACM_LOG(IPACM_LOG_DEBUG, "tx:%d, rt rule hdl=%x ip-type: %d\n", tx_index,
							   new_client_info.qos_rt_rule_hdl_v6, iptype);
					qos_param->qos_client_list.push_front(new_client_info);
					qos_param->client_cnt++;
				}
			}
		} /* end of for loop */
		free((void*)rt_rule->rules);
		free(rt_rule);
	}
	return IPACM_SUCCESS;
}

int IPACM_Lan::if_client_qos_rule_needed(uint8_t * client_mac,
	uint16_t client_vlan_id, list<qos_param_info>::iterator qos_param,
	uint32_t *ipv6_addr)
{
	int ret = false;
	int i = 0;
	list<qos_client_info>::iterator it_qos_client;
	int eth_index;
	uint8_t null_mac[IPA_MAC_ADDR_SIZE] = {0, 0, 0, 0, 0, 0};

	eth_index = get_eth_client_index(client_mac, client_vlan_id);
	if (eth_index == IPACM_INVALID_INDEX)
	{
		IPACM_LOG(IPACM_LOG_ERR, "eth client not found/attached\n");
		return ret;
	}

	// Check if vlan type is matching, if client is non-vlan then qos param can't be vlan and vice versa
	if (qos_param->vlan_id &&
		(client_vlan_id != qos_param->vlan_id))
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "Vlan client for non-vlan qos param or vice-versa, client vlan id %d , qos vlanid %d\n",
						 client_vlan_id, qos_param->vlan_id);
		return ret;
	}

	// Check if mac id is matching the qos rule mac id
	if (memcmp(qos_param->dst_mac_addr, null_mac, sizeof(null_mac)) &&
		memcmp(qos_param->dst_mac_addr, get_client_memptr(eth_client, eth_index)->mac, IPA_MAC_ADDR_SIZE))
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "Destination qos mac address %x:%x:%x:%x:%x:%x requested does not match client mac %x:%x:%x:%x:%x:%x, client vlanid %d\n",
					 qos_param->dst_mac_addr[0], qos_param->dst_mac_addr[1], qos_param->dst_mac_addr[2],
					 qos_param->dst_mac_addr[3], qos_param->dst_mac_addr[4], qos_param->dst_mac_addr[5],
					 get_client_memptr(eth_client, eth_index)->mac[0], get_client_memptr(eth_client, eth_index)->mac[1],
					 get_client_memptr(eth_client, eth_index)->mac[2], get_client_memptr(eth_client, eth_index)->mac[3],
					 get_client_memptr(eth_client, eth_index)->mac[4], get_client_memptr(eth_client, eth_index)->mac[5],
					 client_vlan_id);
		return ret;
	}

	//don't install qos rules if client rules are not set
	if (qos_param->ip_type == IPA_IP_v4)
	{
		if (!get_client_memptr(eth_client, eth_index)->route_rule_set_v4)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "v4 client rule is not set: %d, "
					"cannot install qos v4 rule for this client\n",
				get_client_memptr(eth_client, eth_index)->route_rule_set_v4);
			return ret;
		}
		if (qos_param->ip_tup.dst_ip_addr)
		{
			if (qos_param->ip_tup.dst_ip_addr !=
				get_client_memptr(eth_client, eth_index)->v4_addr)
			{
				IPACM_LOG(IPACM_LOG_ERR, "Mismatched destination qos ip addr 0x%x with client ip 0x%x\n",
					qos_param->ip_tup.dst_ip_addr,
					get_client_memptr(eth_client, eth_index)->v4_addr);
				return ret;
			}
		}
	}

	if (qos_param->ip_type == IPA_IP_v6)
	{
		if (!get_client_memptr(eth_client, eth_index)->route_rule_set_v6)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "v6 client rule is not set: %d, "
				"cannot install qos v6 rule for this client\n",
				get_client_memptr(eth_client, eth_index)->route_rule_set_v6);
			return ret;
		}
		if (qos_param->ip_tup.dst_v6_ip_addr[0] ||
			qos_param->ip_tup.dst_v6_ip_addr[1])
		{
			if (!ipv6_addr)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "NULL IPv6 addr received, cannot install.\n");
				return ret;
			}
			if (qos_param->ip_tup.dst_v6_ip_addr[0] != ipv6_addr[0] ||
				qos_param->ip_tup.dst_v6_ip_addr[1] != ipv6_addr[1] ||
				qos_param->ip_tup.dst_v6_ip_addr[2] != ipv6_addr[2] ||
				qos_param->ip_tup.dst_v6_ip_addr[3] != ipv6_addr[3])
			{
				IPACM_LOG(IPACM_LOG_ERR, "Mismatched destination qos ip addr "
					"0x%x:%x:%x:%x with client ip 0x%x:%x:%x:%x\n",
					qos_param->ip_tup.dst_v6_ip_addr[0],
					qos_param->ip_tup.dst_v6_ip_addr[1],
					qos_param->ip_tup.dst_v6_ip_addr[2],
					qos_param->ip_tup.dst_v6_ip_addr[3],
					ipv6_addr[0],
					ipv6_addr[1],
					ipv6_addr[2],
					ipv6_addr[3]);
				return ret;
			}
		}
	}

	for (it_qos_client = qos_param->qos_client_list.begin(); it_qos_client != qos_param->qos_client_list.end(); ++it_qos_client)
	{
		if (it_qos_client->v4_ip_addr &&
			(it_qos_client->v4_ip_addr == get_client_memptr(eth_client, eth_index)->v4_addr))
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "v4 Client already exists in qos list, Client vlan id %d , qos vlanid %d\n",
					 client_vlan_id, qos_param->vlan_id);
			return ret;
		}

		if (ipv6_addr != NULL &&
			it_qos_client->v6_ip_addr[0] &&
			it_qos_client->v6_ip_addr[0] == ipv6_addr[0] &&
			it_qos_client->v6_ip_addr[1] == ipv6_addr[1] &&
			it_qos_client->v6_ip_addr[2] == ipv6_addr[2] &&
			it_qos_client->v6_ip_addr[3] == ipv6_addr[3]
			)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "v6 Client already exists in qos list, Client vlan id %d , qos vlanid %d\n",
					 client_vlan_id, qos_param->vlan_id);
			return ret;
		}
	}

	ret = true;
	IPACM_LOG(IPACM_LOG_DEBUG, "No qos rule exists for this client, Adding qos rule for client at idx %d\n", eth_index);
	return ret;
}

int IPACM_Lan::install_all_qos_route_rule(uint8_t * client_mac,
	uint16_t client_vlan_id, uint32_t *ipv6_addr)
{

	list<qos_param_info>::iterator it_qos_params;
	int client_idx = 0;
	int eth_index;

	IPACM_LOG(IPACM_LOG_DEBUG, "Install_all_qos_route_rule called start 0x%x, end 0x%x \n",
				IPACM_Iface::ipacmcfg->m_qos_params.begin(),
				IPACM_Iface::ipacmcfg->m_qos_params.end());

	eth_index = get_eth_client_index(client_mac, client_vlan_id);
	if (eth_index == IPACM_INVALID_INDEX)
	{
		IPACM_LOG(IPACM_LOG_ERR, "eth client not found/attached\n");
		return 0;
	}

	if(pthread_mutex_lock(&IPACM_Iface::ipacmcfg->qos_param_list_lock) != 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to lock the mutex\n");
		return IPACM_FAILURE;
	}

	for (it_qos_params = IPACM_Iface::ipacmcfg->m_qos_params.begin();
		it_qos_params != IPACM_Iface::ipacmcfg->m_qos_params.end(); ++it_qos_params)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "Individual qos rules with ip type: %d and tc: %d\n",
			(ipa_ip_type)it_qos_params->ip_type, it_qos_params->traffic_class);
		IPACM_LOG(IPACM_LOG_DEBUG, "Install_all_qos_route_rule it_qos_params called start 0x%x\n",
			   it_qos_params);

		if (it_qos_params->ip_type == IPA_IP_v4)
		{
			if (if_client_qos_rule_needed(client_mac, client_vlan_id,
				it_qos_params, NULL))
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Install qos rules with ip type: %d and tc: %d\n",
					(ipa_ip_type)it_qos_params->ip_type,
					it_qos_params->traffic_class);

				if (IPACM_Iface::ipacmcfg->ipacm_lan_stats_enable == true)
				{
					handle_qos_route_rule_ext_v2(client_mac, client_vlan_id,
					(ipa_ip_type)it_qos_params->ip_type, it_qos_params, NULL);
				}
				else
				{
					handle_qos_route_rule(client_mac, client_vlan_id,
					(ipa_ip_type)it_qos_params->ip_type, it_qos_params, NULL);
				}
			}
		}
		else
		{
			if (ipv6_addr != NULL)
			{
				if (if_client_qos_rule_needed(client_mac, client_vlan_id,
					it_qos_params, ipv6_addr))
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "Install qos rules with ip type: %d and tc: %d\n",
						(ipa_ip_type)it_qos_params->ip_type,
						it_qos_params->traffic_class);

					if (IPACM_Iface::ipacmcfg->ipacm_lan_stats_enable == true)
					{
						handle_qos_route_rule_ext_v2(client_mac, client_vlan_id,
						(ipa_ip_type)it_qos_params->ip_type, it_qos_params, ipv6_addr);
					}
					else
					{
						handle_qos_route_rule(client_mac, client_vlan_id,
						(ipa_ip_type)it_qos_params->ip_type, it_qos_params, ipv6_addr);
					}
				}
			}
			else
			{
				for (int v6_num = 0;
					v6_num < get_client_memptr(eth_client, eth_index)->ipv6_set;
					++v6_num)
				{
					if (if_client_qos_rule_needed(client_mac, client_vlan_id,
						it_qos_params,
						get_client_memptr(eth_client, eth_index)->v6_addr[v6_num]))
					{
						IPACM_LOG(IPACM_LOG_DEBUG, "Install qos rules with ip type: %d and tc: %d\n",
							(ipa_ip_type)it_qos_params->ip_type,
							it_qos_params->traffic_class);

						if (IPACM_Iface::ipacmcfg->ipacm_lan_stats_enable == true)
						{
							handle_qos_route_rule_ext_v2(client_mac, client_vlan_id,
							(ipa_ip_type)it_qos_params->ip_type, it_qos_params,
							get_client_memptr(eth_client, eth_index)->v6_addr[v6_num]);
						}
						else
						{
							handle_qos_route_rule(client_mac, client_vlan_id,
							(ipa_ip_type)it_qos_params->ip_type, it_qos_params,
							get_client_memptr(eth_client, eth_index)->v6_addr[v6_num]);
						}
					}
				}
			}
		}
	}

	if (false == m_routing.Commit(IPA_IP_v4))
	{
		pthread_mutex_unlock(&IPACM_Iface::ipacmcfg->qos_param_list_lock);
		IPACM_LOG(IPACM_LOG_ERR, "QOS Routing rule v4 commit failed!\n");
		return IPACM_FAILURE;
	}

	if (false == m_routing.Commit(IPA_IP_v6))
	{
		pthread_mutex_unlock(&IPACM_Iface::ipacmcfg->qos_param_list_lock);
		IPACM_LOG(IPACM_LOG_ERR, "QOS Routing rule v6 commit failed!\n");
		return IPACM_FAILURE;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "QOS Routing rule added successfully \n");

	pthread_mutex_unlock(&IPACM_Iface::ipacmcfg->qos_param_list_lock);
	return IPACM_SUCCESS;
}

int IPACM_Lan::delete_client_info_from_qos(uint8_t *client_mac,
				uint16_t vlan_id, list<qos_param_info>::iterator qos_param,
				uint32_t *ipv6_addr)
{
	list<qos_client_info>::iterator it_qos_client;
	int eth_index;

	eth_index = get_eth_client_index(client_mac, vlan_id);
	if (eth_index == IPACM_INVALID_INDEX)
	{
		IPACM_LOG(IPACM_LOG_ERR, "eth client not found/attached\n");
		return IPACM_FAILURE;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "Attempting to delete qos entry for client at idx %d"
		" with vlan %d\n", eth_index, vlan_id);

	for (it_qos_client = qos_param->qos_client_list.begin();
		it_qos_client != qos_param->qos_client_list.end(); )
	{
		if (qos_param->ip_type == IPA_IP_v4)
		{
			if (it_qos_client->v4_ip_addr &&
				(it_qos_client->v4_ip_addr ==
					get_client_memptr(eth_client, eth_index)->v4_addr))
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Found a matching vlan %d entry in qos rule list "
					"for client with ipv4: 0x%x\n",
					vlan_id, it_qos_client->v4_ip_addr);

				//Delete the respective route handles
				IPACM_LOG(IPACM_LOG_DEBUG, "Delete client rule from index %d is v4 set %d for hdl %d\n",
					eth_index, it_qos_client->route_rule_set_v4,
					it_qos_client->qos_rt_rule_hdl_v4);

				if (it_qos_client->route_rule_set_v4 &&
					(m_routing.DeleteRoutingHdl(it_qos_client->qos_rt_rule_hdl_v4,
						IPA_IP_v4) == false)) {
					IPACM_LOG(IPACM_LOG_ERR, "Failed to delete v4 qos routing rule hdl %d\n",
						it_qos_client->qos_rt_rule_hdl_v4);
					return IPACM_FAILURE;
				}

				// Delete respective header processing contexts
				IPACM_LOG(IPACM_LOG_DEBUG, "Deleting dscp v4 hpc 0x%x\n", it_qos_client->dscp_hpc_hdl_v4);
				if (it_qos_client->dscp_hpc_hdl_v4)
				{
					if (m_header.DeleteHeaderProcCtx(it_qos_client->dscp_hpc_hdl_v4)
						== false)
					{
						IPACM_LOG(IPACM_LOG_ERR, "Failed to delete qos dscp hpc v4 hdl 0x%x\n",
						it_qos_client->qos_rt_rule_hdl_v4);
						return IPACM_FAILURE;
					}
				}

				it_qos_client =
					qos_param->qos_client_list.erase(it_qos_client);
				qos_param->client_cnt--;
				IPACM_LOG(IPACM_LOG_DEBUG, "Current client_cnt %d\n", qos_param->client_cnt);
			}
			else
			{
				it_qos_client++;
			}
		}
		else
		{
			if (ipv6_addr == NULL)
			{
				/* Check all v6 addresses of the client. */
				for (int v6_num = 0; v6_num < IPV6_NUM_ADDR; v6_num++)
				{
					if (it_qos_client->v6_ip_addr[0] &&
						it_qos_client->v6_ip_addr[0] ==
						get_client_memptr(eth_client, eth_index)->v6_addr[v6_num][0] &&
						it_qos_client->v6_ip_addr[1] ==
						get_client_memptr(eth_client, eth_index)->v6_addr[v6_num][1] &&
						it_qos_client->v6_ip_addr[2] ==
						get_client_memptr(eth_client, eth_index)->v6_addr[v6_num][2] &&
						it_qos_client->v6_ip_addr[3] ==
						get_client_memptr(eth_client, eth_index)->v6_addr[v6_num][3])
					{
						IPACM_LOG(IPACM_LOG_DEBUG, "Delete client rule from index %d is"
						" v6 set %d for hdl %d\n", eth_index,
						it_qos_client->route_rule_set_v6,
						it_qos_client->qos_rt_rule_hdl_v6);
						if (it_qos_client->route_rule_set_v6 &&
							(m_routing.DeleteRoutingHdl(
								it_qos_client->qos_rt_rule_hdl_v6,
								IPA_IP_v6) == false)) {
							IPACM_LOG(IPACM_LOG_ERR, "Failed to delete v6 qos routing rule hdl %d\n",
								it_qos_client->qos_rt_rule_hdl_v6);
							return IPACM_FAILURE;
						}

						IPACM_LOG(IPACM_LOG_DEBUG, "Deleting dscp v6 hpc 0x%x\n", it_qos_client->dscp_hpc_hdl_v6);
						if (it_qos_client->dscp_hpc_hdl_v6)
						{
							if (m_header.DeleteHeaderProcCtx(it_qos_client->dscp_hpc_hdl_v6)
								== false)
							{
								IPACM_LOG(IPACM_LOG_ERR, "Failed to delete qos dscp hpc v6 hdl 0x%x\n",
								it_qos_client->qos_rt_rule_hdl_v6);
								return IPACM_FAILURE;
							}
						}

						it_qos_client =
							qos_param->qos_client_list.erase(it_qos_client);
						qos_param->client_cnt--;
						IPACM_LOG(IPACM_LOG_DEBUG, "After V6 NULL delete, client_cnt %d\n",
							qos_param->client_cnt);
						continue;
					}
				}
				it_qos_client++;
			}
			else
			{
				if (it_qos_client->v6_ip_addr[0] &&
					it_qos_client->v6_ip_addr[0] == ipv6_addr[0] &&
					it_qos_client->v6_ip_addr[1] == ipv6_addr[1] &&
					it_qos_client->v6_ip_addr[2] == ipv6_addr[2] &&
					it_qos_client->v6_ip_addr[3] == ipv6_addr[3])
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "Delete client rule from index %d is"
					" v6 set %d for hdl %d\n", eth_index,
					it_qos_client->route_rule_set_v6,
					it_qos_client->qos_rt_rule_hdl_v6);
					if (it_qos_client->route_rule_set_v6 &&
						(m_routing.DeleteRoutingHdl(
							it_qos_client->qos_rt_rule_hdl_v6,
							IPA_IP_v6) == false)) {
						IPACM_LOG(IPACM_LOG_ERR, "Failed to delete v6 qos routing rule hdl %d\n",
							it_qos_client->qos_rt_rule_hdl_v6);
						return IPACM_FAILURE;
					}

					IPACM_LOG(IPACM_LOG_DEBUG, "Deleting dscp v6 hpc 0x%x\n", it_qos_client->dscp_hpc_hdl_v6);
					if (it_qos_client->dscp_hpc_hdl_v6)
					{
						if (m_header.DeleteHeaderProcCtx(it_qos_client->dscp_hpc_hdl_v6)
							== false)
						{
							IPACM_LOG(IPACM_LOG_ERR, "Failed to delete qos dscp hpc v6 hdl 0x%x\n",
							it_qos_client->qos_rt_rule_hdl_v6);
							return IPACM_FAILURE;
						}
					}

					it_qos_client =
						qos_param->qos_client_list.erase(it_qos_client);
					qos_param->client_cnt--;
					IPACM_LOG(IPACM_LOG_DEBUG, "After v6 delete, client_cnt %d\n",
						qos_param->client_cnt);
				}
				else
				{
					it_qos_client++;
				}
			}
		}
	}
	IPACM_LOG(IPACM_LOG_DEBUG, "Final client_cnt %d\n", qos_param->client_cnt);
	return IPACM_SUCCESS;
}

int IPACM_Lan::delete_client_qos_rule(uint8_t *client_mac, uint16_t vlan_id,
	ipa_ip_type iptype, uint32_t *ipv6_addr)
{
	list<qos_param_info>::iterator it_qos_params;

	if(pthread_mutex_lock(&IPACM_Iface::ipacmcfg->qos_param_list_lock) != 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to lock the mutex\n");
		return IPACM_FAILURE;
	}

	for (it_qos_params = IPACM_Iface::ipacmcfg->m_qos_params.begin();
		(it_qos_params != IPACM_Iface::ipacmcfg->m_qos_params.end()); ++it_qos_params)
	{
		if (it_qos_params->ip_type != iptype)
		{
			continue;
		}
		delete_client_info_from_qos(client_mac, vlan_id, it_qos_params, ipv6_addr);
	}

	pthread_mutex_unlock(&IPACM_Iface::ipacmcfg->qos_param_list_lock);
	return IPACM_SUCCESS;
}

int IPACM_Lan::delete_all_client_info_from_qos(list<qos_param_info>::iterator qos_param)
{
	list<qos_client_info>::iterator it_qos_client;
	int ret = IPACM_SUCCESS;

	for (it_qos_client = qos_param->qos_client_list.begin();
		it_qos_client != qos_param->qos_client_list.end(); )
	{
		//Delete the respective route handles
		IPACM_LOG(IPACM_LOG_DEBUG, "Delete client rule from is v4 set %d for hdl %d\n",
				   it_qos_client->route_rule_set_v4, it_qos_client->qos_rt_rule_hdl_v4);

		if (it_qos_client->route_rule_set_v4 &&
			(m_routing.DeleteRoutingHdl(it_qos_client->qos_rt_rule_hdl_v4, IPA_IP_v4) == false)) {
			IPACM_LOG(IPACM_LOG_ERR, "Failed to delete v4 qos routing rule hdl %d\n", it_qos_client->qos_rt_rule_hdl_v4);
			ret =  IPACM_FAILURE;
		}

		// Delete respective header processing contexts
		IPACM_LOG(IPACM_LOG_DEBUG, "Deleting dscp v4 hpc 0x%x\n", it_qos_client->dscp_hpc_hdl_v4);
		if (it_qos_client->dscp_hpc_hdl_v4)
		{
			if (m_header.DeleteHeaderProcCtx(it_qos_client->dscp_hpc_hdl_v4)
					== false)
			{
				IPACM_LOG(IPACM_LOG_ERR, "Failed to delete qos dscp hpc v4 hdl 0x%x\n",
				it_qos_client->qos_rt_rule_hdl_v4);
				return IPACM_FAILURE;
			}
		}

		IPACM_LOG(IPACM_LOG_DEBUG, "Delete client rule from is v6 set %d for hdl %d\n",
				   it_qos_client->route_rule_set_v6,
				   it_qos_client->qos_rt_rule_hdl_v6);
		if (it_qos_client->route_rule_set_v6 &&
			it_qos_client->qos_rt_rule_hdl_v6 &&
			(m_routing.DeleteRoutingHdl(it_qos_client->qos_rt_rule_hdl_v6, IPA_IP_v6) == false)) {
			IPACM_LOG(IPACM_LOG_ERR, "Failed to delete v6 qos routing rule hdl %d\n", it_qos_client->qos_rt_rule_hdl_v6);
			ret = IPACM_FAILURE;
		}

		IPACM_LOG(IPACM_LOG_DEBUG, "Deleting dscp v6 hpc 0x%x\n", it_qos_client->dscp_hpc_hdl_v6);
		if (it_qos_client->dscp_hpc_hdl_v6)
		{
			if (m_header.DeleteHeaderProcCtx(it_qos_client->dscp_hpc_hdl_v6)
					== false)
			{
				IPACM_LOG(IPACM_LOG_ERR, "Failed to delete qos dscp hpc v6 hdl 0x%x\n",
				it_qos_client->qos_rt_rule_hdl_v6);
				return IPACM_FAILURE;
			}
		}

		it_qos_client = qos_param->qos_client_list.erase(it_qos_client);
		qos_param->client_cnt--;
	}
	IPACM_LOG(IPACM_LOG_DEBUG, "Qos client list size:%d vs %d\n",
		qos_param->qos_client_list.size(), qos_param->client_cnt);
	return ret;
}

int IPACM_Lan::delete_all_client_qos_rules()
{
	list<qos_param_info>::iterator it_qos_params;

	IPACM_LOG(IPACM_LOG_DEBUG, "Deleting all client rules from qos config\n");
	if(pthread_mutex_lock(&IPACM_Iface::ipacmcfg->qos_param_list_lock) != 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to lock the mutex\n");
		return IPACM_FAILURE;
	}

	for (it_qos_params = IPACM_Iface::ipacmcfg->m_qos_params.begin(); it_qos_params != IPACM_Iface::ipacmcfg->m_qos_params.end(); ++it_qos_params)
	{
		delete_all_client_info_from_qos(it_qos_params);
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "Qos params list size after deleting client is now :%d \n", IPACM_Iface::ipacmcfg->m_qos_params.size());
	pthread_mutex_unlock(&IPACM_Iface::ipacmcfg->qos_param_list_lock);
	return IPACM_SUCCESS;
}

#ifdef FEATURE_IPACM_PER_CLIENT_STATS
void IPACM_Lan::handle_stats_client_connect(int if_index, uint8_t *mac_addr)
{
	int ipa_interface_index = -1;

	ipa_interface_index = iface_ipa_index_query(if_index);
	if (ipa_interface_index == ipa_if_num)
	{
		IPACM_LOG(IPACM_LOG_INFO, "Received IPA_LAN_CLIENT_CONNECT_EVENT\n");
		/* Check if we can add this to the active list. */
		/* Active List:- Clients for which index is less than IPA_MAX_NUM_HW_PATH_CLIENTS. */
		if(is_odu)
		{
			for (int i = 0; i < IPA_MAX_NUM_HW_PATH_CLIENTS; i++)
			{
				if (memcmp(active_lan_client_index_odu[i].mac, mac_addr, IPA_MAC_ADDR_SIZE) == 0)
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "MAC %02x:%02x:%02x:%02x:%02x:%02x has been received already, return\n",
						mac_addr[0], mac_addr[1], mac_addr[2],
						mac_addr[3], mac_addr[4], mac_addr[5]);
					return; // MAC found
				}
			}
		}
		else
		{
			for (int i = 0; i < IPA_MAX_NUM_HW_PATH_CLIENTS; i++)
			{
				if (memcmp(active_lan_client_index[i].mac, mac_addr, IPA_MAC_ADDR_SIZE) == 0)
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "MAC %02x:%02x:%02x:%02x:%02x:%02x has been received already, return\n",
						mac_addr[0], mac_addr[1], mac_addr[2],
						mac_addr[3], mac_addr[4], mac_addr[5]);
					return; // MAC found
				}
			}
		}

		if (get_free_active_lan_stats_index(mac_addr) == -1)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Failed to reserve active lan_stats index, try inactive list. \n");
			/* Try to get the inactive index which can be used later. */
			if (get_free_inactive_lan_stats_index(mac_addr) == -1)
			{
				IPACM_LOG(IPACM_LOG_ERR, "Failed to reserve inactive lan_stats index, return\n");
			}
			return;
		}
		/* Check if the client is inactive list and remove it*/
		if (reset_inactive_lan_stats_index(mac_addr) == -1)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Failed to reset inactive lan_stats index, return\n");
		}
		/* Check if the client is already initialized and add filter/routing rules. */
		IPACM_Lan::handle_lan_client_connect(mac_addr);
	}

}
int IPACM_Lan::handle_lan_client_connect(uint8_t *mac_addr)
{
	int eth_index, res = IPACM_SUCCESS;
	ipacm_ext_prop* ext_prop;
	struct wan_ioctl_lan_client_info *client_info;
#ifdef IPA_HW_FNR_STATS
	uint8_t cnt_idx;
#endif //IPA_HW_FNR_STATS

	IPACM_LOG(IPACM_LOG_DEBUG, "Received mac_addr MAC %02x:%02x:%02x:%02x:%02x:%02x\n",
			mac_addr[0], mac_addr[1], mac_addr[2],
			mac_addr[3], mac_addr[4], mac_addr[5]);

	eth_index = get_eth_client_index(mac_addr);
	if (eth_index == IPACM_INVALID_INDEX)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "wlan client not found/attached \n");
		return IPACM_SUCCESS;
	}

	if (get_client_memptr(eth_client, eth_index)->lan_stats_idx != -1)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "Lan client already has lan_stats index. \n");
		return IPACM_FAILURE;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "Is ODU client? %s\n", is_odu?"Yes":"No");
	get_client_memptr(eth_client, eth_index)->lan_stats_idx = get_lan_stats_index(mac_addr);

	if (get_client_memptr(eth_client, eth_index)->lan_stats_idx == -1)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "No active index..abort \n");
		return IPACM_FAILURE;
	}
	if (IPACM_Iface::ipacmcfg->ipacm_lan_stats_enable == true)
	{
		client_info = (struct wan_ioctl_lan_client_info *)malloc(sizeof(struct wan_ioctl_lan_client_info));
		if (client_info == NULL)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Unable to allocate memory\n");
			res = IPACM_FAILURE;
			goto fail;
		}
		memset(client_info, 0, sizeof(struct wan_ioctl_lan_client_info));
		if (ipa_if_cate == LAN_IF)
		{
			client_info->device_type = IPACM_CLIENT_DEVICE_TYPE_USB;
		}
		else if (ipa_if_cate == ODU_IF && is_odu == true)
		{
			client_info->device_type = IPACM_CLIENT_DEVICE_TYPE_ODU;
		}
		else if (ipa_if_cate == ODU_IF)
		{
			client_info->device_type = IPACM_CLIENT_DEVICE_TYPE_ETH;
		}
		else
		{
			IPACM_LOG(IPACM_LOG_ERR, "Unsupported interface category: %d\n", ipa_if_cate);
			res = IPACM_FAILURE;
			goto fail;
		}
		memcpy(client_info->mac,
				get_client_memptr(eth_client, eth_index)->mac,
				IPA_MAC_ADDR_SIZE);
		client_info->client_init = 1;
		client_info->client_idx = get_client_memptr(eth_client, eth_index)->lan_stats_idx;
		client_info->ul_src_pipe = (enum ipa_client_type) IPA_CLIENT_MAX;
		client_info->hdr_len = hdr_len;
		if (rx_prop)
		{
			client_info->ul_src_pipe = rx_prop->rx[0].src_pipe;
		}
               IPACM_LOG(IPACM_LOG_DEBUG, "client_info->client_idx :%d \n", client_info->client_idx);
               IPACM_LOG(IPACM_LOG_DEBUG, "client_info->ul_src_pipe :%d \n", client_info->ul_src_pipe);
               IPACM_LOG(IPACM_LOG_DEBUG, "client_info->hdr_len :%d \n", client_info->hdr_len);
               IPACM_LOG(IPACM_LOG_DEBUG, "client_info->device_type :%d \n", client_info->device_type);
#ifdef IPA_HW_FNR_STATS
		/* Set UL and DL cnt_idx based on version check */
		if (IPACM_Iface::ipacmcfg->hw_fnr_stats_support && !get_client_memptr(eth_client, eth_index)->index_populated) 
		{
			pthread_mutex_lock(&IPACM_Iface::ipacmcfg->cnt_idx_lock);
			cnt_idx = IPACM_Iface::ipacmcfg->get_free_cnt_idx();
			pthread_mutex_unlock(&IPACM_Iface::ipacmcfg->cnt_idx_lock);
			if (cnt_idx == -1)
			{
				IPACM_LOG(IPACM_LOG_ERR, "Got invalid cnt_idx. Abort\n");
				res = IPACM_FAILURE;
				goto fail;
			}
			client_info->ul_cnt_idx = cnt_idx;
			client_info->dl_cnt_idx = cnt_idx + 1;
			/* Store this in the client specific strcuture */
			get_client_memptr(eth_client, eth_index)->dl_cnt_idx = client_info->dl_cnt_idx;
			get_client_memptr(eth_client, eth_index)->ul_cnt_idx = client_info->ul_cnt_idx;
			get_client_memptr(eth_client, eth_index)->index_populated = true;
			IPACM_LOG(IPACM_LOG_INFO, "Got lan connect event. UL/DL indices set %u, %u\n", client_info->ul_cnt_idx, client_info->dl_cnt_idx);
		}
#endif //IPA_HW_FNR_STATS
		if (set_lan_client_info(client_info))
		{
			res = IPACM_FAILURE;
			free(client_info);
			goto fail;
		}
		free(client_info);
		if (IPACM_Wan::isWanUP(ipa_if_num))
		{
			if(IPACM_Wan::backhaul_is_sta_mode == false)
			{
				ext_prop = IPACM_Iface::ipacmcfg->GetExtProp(IPA_IP_v4);
#ifdef IPA_HW_FNR_STATS
				if (IPACM_Iface::ipacmcfg->hw_fnr_stats_support)
						install_uplink_filter_rule_per_client_v2(ext_prop, IPA_IP_v4, IPACM_Wan::getXlat_Mux_Id(),
								get_client_memptr(eth_client, eth_index)->mac,
								get_client_memptr(eth_client, eth_index)->ul_cnt_idx);
				else
#endif //IPA_HW_FNR_STATS
					install_uplink_filter_rule_per_client(ext_prop, IPA_IP_v4, IPACM_Wan::getXlat_Mux_Id(), get_client_memptr(eth_client, eth_index)->mac);
				get_client_memptr(eth_client, eth_index)->ipv4_ul_rules_set = true;
			}
		}
		if(IPACM_Wan::isWanUP_V6(ipa_if_num))
		{
			if(IPACM_Wan::backhaul_is_sta_mode == false)
			{
				ext_prop = IPACM_Iface::ipacmcfg->GetExtProp(IPA_IP_v6);
#ifdef IPA_HW_FNR_STATS
				if (IPACM_Iface::ipacmcfg->hw_fnr_stats_support)
					install_uplink_filter_rule_per_client_v2(ext_prop, IPA_IP_v6, 0, get_client_memptr(eth_client, eth_index)->mac,
							get_client_memptr(eth_client, eth_index)->ul_cnt_idx);
				else
#endif //IPA_HW_FNR_STATS
					install_uplink_filter_rule_per_client(ext_prop, IPA_IP_v6, 0, get_client_memptr(eth_client, eth_index)->mac);
				get_client_memptr(eth_client, eth_index)->ipv6_ul_rules_set = true;
			}
		}
#ifdef IPA_HW_FNR_STATS
		if (IPACM_Iface::ipacmcfg->hw_fnr_stats_support) {
			handle_eth_client_route_rule_ext_v2(get_client_memptr(eth_client, eth_index)->mac, IPA_IP_v4,
				get_client_memptr(eth_client, eth_index)->dl_cnt_idx);
			handle_eth_client_route_rule_ext_v2(get_client_memptr(eth_client, eth_index)->mac, IPA_IP_v6,
				get_client_memptr(eth_client, eth_index)->dl_cnt_idx);
		}
		else
#endif //IPA_HW_FNR_STATS
		{
			handle_eth_client_route_rule_ext(get_client_memptr(eth_client, eth_index)->mac, IPA_IP_v4);
			handle_eth_client_route_rule_ext(get_client_memptr(eth_client, eth_index)->mac, IPA_IP_v6);
		}

		install_all_qos_route_rule(get_client_memptr(eth_client, eth_index)->mac, 0, NULL);
	}
	return IPACM_SUCCESS;
fail:
	/* Reset the mac from active list. */
	reset_active_lan_stats_index(get_client_memptr(eth_client, eth_index)->lan_stats_idx, mac_addr);
	/* Add the mac to inactive list. */
	get_free_inactive_lan_stats_index(mac_addr);
	get_client_memptr(eth_client, eth_index)->lan_stats_idx = -1;
	return IPACM_FAILURE;
}

int IPACM_Lan::handle_lan_client_disconnect(uint8_t *mac_addr)
{
	int i;
	uint8_t mac[IPA_MAC_ADDR_SIZE];

	IPACM_LOG(IPACM_LOG_DEBUG, "Is ODU client? %s\n", is_odu?"Yes":"No");

	/* Check if the client is in active list and remove it. */
	if (reset_active_lan_stats_index(get_lan_stats_index(mac_addr), mac_addr) == -1)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to reset active lan_stats index, try inactive list. \n");
		/* If it is not in active list, check inactive list and remove it. */
		if (reset_inactive_lan_stats_index(mac_addr) == -1)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Failed to reserve inactive lan_stats index, return\n");
		}
		return IPACM_SUCCESS;
	}
	/* As we have free lan stats index. */
	/* Go through the inactive list and pick the first available one to add it to active list. */
	if (get_available_inactive_lan_client(mac) == IPACM_FAILURE)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Error in getting in active client.\n");
		return IPACM_FAILURE;
	}

	/* Add the mac to the active list. */
	if (get_free_active_lan_stats_index(mac) == -1)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "Free active index not available. Abort\n");
		return IPACM_FAILURE;
	}

	/* Remove the mac from inactive list. */
	if (reset_inactive_lan_stats_index(mac) == IPACM_FAILURE)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to remove the client from inactive list. Check\n");
	}

	/* Process the new lan stats index. */
	return handle_lan_client_connect(mac);
}

#ifdef IPA_HW_FNR_STATS
int IPACM_Lan::handle_eth_client_route_rule_ext_v2(uint8_t *mac_addr, ipa_ip_type iptype, uint8_t dl_cnt_idx)
{
	struct ipa_ioc_add_rt_rule_ext_v2 *rt_rule;
	struct ipa_rt_rule_add_ext_v2 *rt_rule_entry;
	uint32_t tx_index;
	int eth_index,v6_num,idx;
	const int NUM = 1;
	ipacm_event_data_all data;
	uint64_t rules;
	char iface_name[IPA_IFACE_NAME_LEN] = {0};

	if(tx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "No rx properties registered for iface %s\n", dev_name);
		return IPACM_SUCCESS;
	}
	IPACM_LOG(IPACM_LOG_DEBUG, "Received mac_addr MAC %02x:%02x:%02x:%02x:%02x:%02x\n",
					mac_addr[0], mac_addr[1], mac_addr[2],
					mac_addr[3], mac_addr[4], mac_addr[5]);

	for(idx = 0; idx < num_eth_client; idx++)
	{
		if(memcmp(get_client_memptr(eth_client, idx)->mac,
					mac_addr,IPA_MAC_ADDR_SIZE) == 0)
		{
			eth_index = idx;
		}
		else
		{
			continue;
		}

		if (get_client_memptr(eth_client, eth_index)->lan_stats_idx == -1)
		{
			if(get_client_memptr(eth_client, eth_index)->vlan_id != 0)
			{
				if(get_lan_stats_index(get_client_memptr(eth_client, eth_index)->mac) != -1)
				{
					get_client_memptr(eth_client, eth_index)->lan_stats_idx =
					get_lan_stats_index(get_client_memptr(eth_client, eth_index)->mac);
					get_client_memptr(eth_client, eth_index)->dl_cnt_idx = dl_cnt_idx;
					get_client_memptr(eth_client, eth_index)->index_populated = true;
					IPACM_LOG(IPACM_LOG_DEBUG, "Seems vlan %d also having same mac_addr %02x:%02x:%02x:%02x:%02x:%02x so added same lan stats index %d \n",
						get_client_memptr(eth_client, eth_index)->vlan_id,
						mac_addr[0], mac_addr[1], mac_addr[2],
						mac_addr[3], mac_addr[4], mac_addr[5],
						get_client_memptr(eth_client, eth_index)->lan_stats_idx);
				}
				else
				{
					//continue to check all eth clients if any other vlans have same mac.
					continue;
				}
			}
			else
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Lan client index not attached. \n");
				return IPACM_SUCCESS;
			}
		}
		if (iptype==IPA_IP_v4) {
			IPACM_LOG(IPACM_LOG_DEBUG, "eth client index: %d, ip-type: %d, ipv4_set:%d, ipv4_rule_set:%d \n", eth_index, iptype,
						get_client_memptr(eth_client, eth_index)->ipv4_set,
						get_client_memptr(eth_client, eth_index)->route_rule_set_v4);
		} else {
			IPACM_LOG(IPACM_LOG_DEBUG, "eth client index: %d, ip-type: %d, ipv6_set:%d, ipv6_rule_num:%d \n", eth_index, iptype,
						get_client_memptr(eth_client, eth_index)->ipv6_set,
						get_client_memptr(eth_client, eth_index)->route_rule_set_v6);
		}
		/* Add default routing rules if not set yet */
		if ((iptype == IPA_IP_v4
				&& get_client_memptr(eth_client, eth_index)->route_rule_set_v4 == false
				&& get_client_memptr(eth_client, eth_index)->ipv4_set == true)
				|| (iptype == IPA_IP_v6
				&& get_client_memptr(eth_client, eth_index)->route_rule_set_v6 < get_client_memptr(eth_client, eth_index)->ipv6_set
				))
		{
			if(IPACM_Iface::ipacmcfg->GetIPAVer() >= IPA_HW_None && IPACM_Iface::ipacmcfg->GetIPAVer() < IPA_HW_v4_0)
			{
				/* Add corresponding ipa_rm_resource_name of TX-endpoint up before IPV6 RT-rule set */
				IPACM_LOG(IPACM_LOG_DEBUG, "dev %s add producer dependency\n", dev_name);
				if (tx_prop != NULL)
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "depend Got pipe %d rm index : %d \n", tx_prop->tx[0].dst_pipe, IPACM_Iface::ipacmcfg->ipa_client_rm_map_tbl[tx_prop->tx[0].dst_pipe]);
					IPACM_Iface::ipacmcfg->AddRmDepend(IPACM_Iface::ipacmcfg->ipa_client_rm_map_tbl[tx_prop->tx[0].dst_pipe],false);
				}
			}
			rt_rule = (struct ipa_ioc_add_rt_rule_ext_v2 *)
			 	calloc(1, sizeof(struct ipa_ioc_add_rt_rule_ext_v2));
			if (rt_rule == NULL)
			{
				IPACM_LOG(IPACM_LOG_ERR, "Error allocating ipa_ioc_add_rt_rule memory...\n");
				return IPACM_FAILURE;
			}

			rt_rule->rules = (uintptr_t)calloc(NUM, sizeof(struct ipa_rt_rule_add_ext_v2));
			if (!rt_rule->rules) {
				IPACM_LOG(IPACM_LOG_ERR, "Error allocating memory for routing rule\n");
				free(rt_rule);
				return IPACM_FAILURE;
			}

			rt_rule->commit = 1;
			rt_rule->num_rules = (uint8_t)NUM;
			rt_rule->ip = iptype;
			rt_rule->rule_add_ext_size = sizeof(struct ipa_rt_rule_add_ext_v2);
			for (tx_index = 0; tx_index < iface_query->num_tx_props; tx_index++)
			{
				if (IPACM_Iface::ipacmcfg->ipacm_qos_enable && tx_index >= 2)
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "Qos is enabled, install client rule only on default pipe, current tx_idx %d\n",tx_index);
					continue;
				}

				if(tx_prop && (iptype != tx_prop->tx[tx_index].ip))
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "Tx:%d, ip-type: %d conflict ip-type: %d no RT-rule added\n",
							tx_index, tx_prop->tx[tx_index].ip,iptype);
					continue;
				}
				rules = rt_rule->rules;
				rt_rule_entry = (struct ipa_rt_rule_add_ext_v2 *)rules;
				rt_rule_entry->at_rear = 0;
				rt_rule_entry->rule.enable_stats = true;
				rt_rule_entry->rule.cnt_idx = dl_cnt_idx;
				if (iptype == IPA_IP_v4)
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "client index(%d):ipv4 address: 0x%x\n", eth_index,
						get_client_memptr(eth_client, eth_index)->v4_addr);

					IPACM_LOG(IPACM_LOG_DEBUG, "client(%d): v4 header handle:(0x%x)\n",
							 eth_index,
							 get_client_memptr(eth_client, eth_index)->hdr_hdl_v4);
					strlcpy(rt_rule->rt_tbl_name,
									IPACM_Iface::ipacmcfg->rt_tbl_lan_v4.name,
									sizeof(rt_rule->rt_tbl_name));
					rt_rule->rt_tbl_name[IPA_RESOURCE_NAME_MAX-1] = '\0';
					rt_rule_entry->rule.dst = tx_prop->tx[tx_index].dst_pipe;
					memcpy(&rt_rule_entry->rule.attrib,
							 &tx_prop->tx[tx_index].attrib,
							 sizeof(rt_rule_entry->rule.attrib));
					rt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_DST_ADDR;
					rt_rule_entry->rule.hdr_hdl = get_client_memptr(eth_client, eth_index)->hdr_hdl_v4;
					rt_rule_entry->rule.attrib.u.v4.dst_addr = get_client_memptr(eth_client, eth_index)->v4_addr;
					rt_rule_entry->rule.attrib.u.v4.dst_addr_mask = 0xFFFFFFFF;
					rt_rule_entry->rule.enable_stats = true;
					rt_rule_entry->rule.cnt_idx = dl_cnt_idx;
					rt_rule_entry->rule.hashable = true;
					rt_rule_entry->rule_id = 0;
					UapiHelper::ruleTtlUpdateSet(rt_rule_entry->rule);
					IPACM_LOG(IPACM_LOG_DEBUG, "ttl_update = %u\n", rt_rule_entry->rule.ttl_update);
					IPACM_LOG(IPACM_LOG_DEBUG, "Add v4 route rule table %s\n", rt_rule->rt_tbl_name);
					if (false == m_routing.AddRoutingRuleExt_v2(rt_rule))
					{
						IPACM_LOG(IPACM_LOG_ERR, "Routing rule addition failed!\n");
						free((void *)rt_rule->rules);
						free(rt_rule);
						return IPACM_FAILURE;
					}

					/* copy ipv4 RT hdl */
					get_client_memptr(eth_client, eth_index)->eth_rt_hdl[tx_index].eth_rt_rule_hdl_v4 =
						((struct ipa_rt_rule_add_ext_v2 *)rt_rule->rules)[0].rt_rule_hdl;
					IPACM_LOG(IPACM_LOG_DEBUG, "tx:%d, rt rule id=%x ip-type: %d\n", tx_index,
							rt_rule_entry->rule_id, iptype);
					get_client_memptr(eth_client, eth_index)->route_rule_set_v4 = true;
					/* Add NAT rules after ipv4 RT rules are set */
					if(get_client_memptr(eth_client, eth_index)->if_index_set)
					{
						memset(&data, 0, sizeof(data));
						data.if_index = get_client_memptr(eth_client, eth_index)->if_index;
						ipa_get_if_name(iface_name, data.if_index);
						strlcpy(data.iface_name, iface_name, sizeof(data.iface_name));
						data.iptype = IPA_IP_v4;
						data.ipv4_addr = get_client_memptr(eth_client, eth_index)->v4_addr;
						HandleNeighIpAddrAddEvt(&data);
					}
				} else {

					for(v6_num = get_client_memptr(eth_client, eth_index)->route_rule_set_v6;v6_num < get_client_memptr(eth_client, eth_index)->ipv6_set;v6_num++)
					{
						IPACM_LOG(IPACM_LOG_DEBUG, "client(%d): v6 header handle:(0x%x)\n",
								eth_index,
								get_client_memptr(eth_client, eth_index)->hdr_hdl_v6);
						/* v6 LAN_RT_TBL */
						strlcpy(rt_rule->rt_tbl_name,
								IPACM_Iface::ipacmcfg->rt_tbl_v6.name,
								sizeof(rt_rule->rt_tbl_name));
						rt_rule->rt_tbl_name[IPA_RESOURCE_NAME_MAX-1] = '\0';
						/* Support QCMAP LAN traffic feature, send to A5 */
						rt_rule_entry->rule.dst = IPA_CLIENT_APPS_LAN_CONS;
						memset(&rt_rule_entry->rule.attrib, 0, sizeof(rt_rule_entry->rule.attrib));
						rt_rule_entry->rule.hdr_hdl = 0;
						rt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_DST_ADDR;
						rt_rule_entry->rule.attrib.u.v6.dst_addr[0] = get_client_memptr(eth_client, eth_index)->v6_addr[v6_num][0];
						rt_rule_entry->rule.attrib.u.v6.dst_addr[1] = get_client_memptr(eth_client, eth_index)->v6_addr[v6_num][1];
						rt_rule_entry->rule.attrib.u.v6.dst_addr[2] = get_client_memptr(eth_client, eth_index)->v6_addr[v6_num][2];
						rt_rule_entry->rule.attrib.u.v6.dst_addr[3] = get_client_memptr(eth_client, eth_index)->v6_addr[v6_num][3];
						rt_rule_entry->rule.attrib.u.v6.dst_addr_mask[0] = 0xFFFFFFFF;
						rt_rule_entry->rule.attrib.u.v6.dst_addr_mask[1] = 0xFFFFFFFF;
						rt_rule_entry->rule.attrib.u.v6.dst_addr_mask[2] = 0xFFFFFFFF;
						rt_rule_entry->rule.attrib.u.v6.dst_addr_mask[3] = 0xFFFFFFFF;
						rt_rule_entry->rule.enable_stats = true;
						rt_rule_entry->rule.cnt_idx = dl_cnt_idx;
						rt_rule_entry->rule.hashable = true;
						rt_rule_entry->rule_id = 0;
						IPACM_LOG(IPACM_LOG_ERR, "Add v6 route rule table nanme = %s\n", rt_rule->rt_tbl_name);
						if (false == m_routing.AddRoutingRuleExt_v2(rt_rule))
						{
							IPACM_LOG(IPACM_LOG_ERR, "Routing rule addition failed!\n");
							free((void *)rt_rule->rules);
							free(rt_rule);
							return IPACM_FAILURE;
						}
						get_client_memptr(eth_client, eth_index)->eth_rt_hdl[tx_index].eth_rt_rule_hdl_v6[v6_num] =
							((struct ipa_rt_rule_add_ext_v2 *)rt_rule->rules)[0].rt_rule_hdl;
						IPACM_LOG(IPACM_LOG_DEBUG, "tx:%d, rt rule id=%x ip-type: %d\n", tx_index,
							rt_rule_entry->rule_id, iptype);
						/*Copy same rule to v6 WAN RT TBL*/
						strlcpy(rt_rule->rt_tbl_name, IPACM_Iface::ipacmcfg->rt_tbl_wan_v6.name, sizeof(rt_rule->rt_tbl_name));
						rt_rule->rt_tbl_name[IPA_RESOURCE_NAME_MAX-1] = '\0';
						/* Downlink traffic from Wan iface, directly through IPA */
						rt_rule_entry->rule.dst = tx_prop->tx[tx_index].dst_pipe;
						memcpy(&rt_rule_entry->rule.attrib,
								&tx_prop->tx[tx_index].attrib,
								sizeof(rt_rule_entry->rule.attrib));
						rt_rule_entry->rule.hdr_hdl = get_client_memptr(eth_client, eth_index)->hdr_hdl_v6;
						rt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_DST_ADDR;
						rt_rule_entry->rule.attrib.u.v6.dst_addr[0] = get_client_memptr(eth_client, eth_index)->v6_addr[v6_num][0];
						rt_rule_entry->rule.attrib.u.v6.dst_addr[1] = get_client_memptr(eth_client, eth_index)->v6_addr[v6_num][1];
						rt_rule_entry->rule.attrib.u.v6.dst_addr[2] = get_client_memptr(eth_client, eth_index)->v6_addr[v6_num][2];
						rt_rule_entry->rule.attrib.u.v6.dst_addr[3] = get_client_memptr(eth_client, eth_index)->v6_addr[v6_num][3];
						rt_rule_entry->rule.attrib.u.v6.dst_addr_mask[0] = 0xFFFFFFFF;
						rt_rule_entry->rule.attrib.u.v6.dst_addr_mask[1] = 0xFFFFFFFF;
						rt_rule_entry->rule.attrib.u.v6.dst_addr_mask[2] = 0xFFFFFFFF;
						rt_rule_entry->rule.attrib.u.v6.dst_addr_mask[3] = 0xFFFFFFFF;
						rt_rule_entry->rule.enable_stats = true;
						rt_rule_entry->rule.cnt_idx = dl_cnt_idx;
						rt_rule_entry->rule.hashable = true;
						rt_rule_entry->rule_id = 0;
						UapiHelper::ruleTtlUpdateSet(rt_rule_entry->rule);
						IPACM_LOG(IPACM_LOG_DEBUG, "ttl_update = %u\n", rt_rule_entry->rule.ttl_update);
						if (false == m_routing.AddRoutingRuleExt_v2(rt_rule))
						{
							IPACM_LOG(IPACM_LOG_ERR, "Routing rule addition failed!\n");
							free((void *)rt_rule->rules);
							free(rt_rule);
							return IPACM_FAILURE;
						}
						get_client_memptr(eth_client, eth_index)->eth_rt_hdl[tx_index].eth_rt_rule_hdl_v6_wan[v6_num] =
							((struct ipa_rt_rule_add_ext_v2 *)rt_rule->rules)[0].rt_rule_hdl;
						IPACM_LOG(IPACM_LOG_DEBUG, "tx:%d, rt rule id=%x ip-type: %d\n", tx_index,
								rt_rule_entry->rule_id, iptype);

						/* Add IPv6CT rules after ipv6 RT rules are set */
	                                	if(get_client_memptr(eth_client, eth_index)->if_index_set)
						{
							memset(&data, 0, sizeof(data));
							data.if_index = get_client_memptr(eth_client, eth_index)->if_index;
							ipa_get_if_name(iface_name, data.if_index);
							strlcpy(data.iface_name, iface_name, sizeof(data.iface_name));
							data.iptype = IPA_IP_v6;
							memcpy(data.ipv6_addr, get_client_memptr(eth_client, eth_index)->v6_addr[v6_num], sizeof(data.ipv6_addr));
							HandleNeighIpAddrAddEvt(&data);
						}
					}
					get_client_memptr(eth_client, eth_index)->route_rule_set_v6 = get_client_memptr(eth_client, eth_index)->ipv6_set;
					IPACM_LOG(IPACM_LOG_DEBUG, "rt rule entry enable stats = %d, dl cnt index = %u\n", rt_rule_entry->rule.enable_stats, rt_rule_entry->rule.cnt_idx);
				} /* end of for loop */
			}
			free((void *)rt_rule->rules);
			free(rt_rule);
		}
	}
	return IPACM_SUCCESS;
}
#endif //IPA_HW_FNR_STATS

/* handle eth client routing rule with rule id */
int IPACM_Lan::handle_eth_client_route_rule_ext(uint8_t *mac_addr, ipa_ip_type iptype)
{
	struct ipa_ioc_add_rt_rule_ext_v2 rt_rule{};
	struct ipa_rt_rule_add_ext_v2 rt_rule_entry{}, *rulesPtr = nullptr;
	uint32_t tx_index;
	int eth_index,v6_num;
	const int NUM = 1;
	ipacm_event_data_all data;

	if(tx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "No rx properties registered for iface %s\n", dev_name);
		return IPACM_SUCCESS;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "Received mac_addr MAC %02x:%02x:%02x:%02x:%02x:%02x\n",
					 mac_addr[0], mac_addr[1], mac_addr[2],
					 mac_addr[3], mac_addr[4], mac_addr[5]);

	eth_index = get_eth_client_index(mac_addr);
	if (eth_index == IPACM_INVALID_INDEX)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "eth client not found/attached \n");
		return IPACM_SUCCESS;
	}

	if (get_client_memptr(eth_client, eth_index)->lan_stats_idx == -1)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "Lan client index not attached. \n");
		return IPACM_SUCCESS;
	}

	if (iptype==IPA_IP_v4) {
		IPACM_LOG(IPACM_LOG_DEBUG, "eth client index: %d, ip-type: %d, ipv4_set:%d, ipv4_rule_set:%d \n", eth_index, iptype,
					 get_client_memptr(eth_client, eth_index)->ipv4_set,
					 get_client_memptr(eth_client, eth_index)->route_rule_set_v4);
	} else {
		IPACM_LOG(IPACM_LOG_DEBUG, "eth client index: %d, ip-type: %d, ipv6_set:%d, ipv6_rule_num:%d \n", eth_index, iptype,
					 get_client_memptr(eth_client, eth_index)->ipv6_set,
					 get_client_memptr(eth_client, eth_index)->route_rule_set_v6);
	}
	/* Add default routing rules if not set yet */
	if ((iptype == IPA_IP_v4
			 && get_client_memptr(eth_client, eth_index)->route_rule_set_v4 == false
			 && get_client_memptr(eth_client, eth_index)->ipv4_set == true)
			|| (iptype == IPA_IP_v6
		            && get_client_memptr(eth_client, eth_index)->route_rule_set_v6 < get_client_memptr(eth_client, eth_index)->ipv6_set
					))
	{
		if(IPACM_Iface::ipacmcfg->GetIPAVer() >= IPA_HW_None && IPACM_Iface::ipacmcfg->GetIPAVer() < IPA_HW_v4_0)
		{
			/* Add corresponding ipa_rm_resource_name of TX-endpoint up before IPV6 RT-rule set */
			IPACM_LOG(IPACM_LOG_DEBUG, "dev %s add producer dependency\n", dev_name);
			if (tx_prop != NULL)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "depend Got pipe %d rm index : %d \n", tx_prop->tx[0].dst_pipe, IPACM_Iface::ipacmcfg->ipa_client_rm_map_tbl[tx_prop->tx[0].dst_pipe]);
				IPACM_Iface::ipacmcfg->AddRmDepend(IPACM_Iface::ipacmcfg->ipa_client_rm_map_tbl[tx_prop->tx[0].dst_pipe],false);
			}
		}
		rulesPtr = reinterpret_cast<decltype(rulesPtr)>(malloc(sizeof(rt_rule_entry) * NUM));
		if (!rulesPtr) {
			IPACM_LOG(IPACM_LOG_ERR, "malloc failed: %zu\n", sizeof(rt_rule_entry) * NUM);
			return IPACM_FAILURE;
		}
		memset(rulesPtr, 0, sizeof(*rulesPtr) * NUM);
		rt_rule.rules = reinterpret_cast<decltype(rt_rule.rules)>(rulesPtr);

		rt_rule.commit = 1;
		rt_rule.num_rules = (uint8_t)NUM;
		rt_rule.ip = iptype;
		rt_rule.rule_add_ext_size = sizeof(rt_rule_entry);

		for (tx_index = 0; tx_index < iface_query->num_tx_props; tx_index++)
		{
			if (IPACM_Iface::ipacmcfg->ipacm_qos_enable && tx_index >= 2)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Qos is enabled, install client rule only on default pipe, current tx_idx %d\n",tx_index);
				continue;
			}

			if (iptype != tx_prop->tx[tx_index].ip)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Tx:%d, ip-type: %d conflict ip-type: %d no RT-rule added\n",
						tx_index, tx_prop->tx[tx_index].ip,iptype);
				continue;
			}

			rt_rule_entry.at_rear = 0;

			if (iptype == IPA_IP_v4)
			{
				IPACM_LOG(IPACM_LOG_INFO, "client index(%d):ipv4 address: 0x%x\n", eth_index,
					get_client_memptr(eth_client, eth_index)->v4_addr);

				IPACM_LOG(IPACM_LOG_DEBUG, "client(%d): v4 header handle:(0x%x)\n",
						 eth_index,
						 get_client_memptr(eth_client, eth_index)->hdr_hdl_v4);
				strlcpy(rt_rule.rt_tbl_name, IPACM_Iface::ipacmcfg->rt_tbl_lan_v4.name,
					sizeof(rt_rule.rt_tbl_name));
				rt_rule.rt_tbl_name[IPA_RESOURCE_NAME_MAX-1] = '\0';
				rt_rule_entry.rule.dst = tx_prop->tx[tx_index].dst_pipe;
				memcpy(&rt_rule_entry.rule.attrib, &tx_prop->tx[tx_index].attrib,
				       sizeof(rt_rule_entry.rule.attrib));
				rt_rule_entry.rule.attrib.attrib_mask |= IPA_FLT_DST_ADDR;
				rt_rule_entry.rule.hdr_hdl = get_client_memptr(eth_client, eth_index)->hdr_hdl_v4;
				rt_rule_entry.rule.attrib.u.v4.dst_addr = get_client_memptr(eth_client, eth_index)->v4_addr;
				rt_rule_entry.rule.attrib.u.v4.dst_addr_mask = 0xFFFFFFFF;

				if(IPACM_Iface::ipacmcfg->GetIPAVer() >= IPA_HW_v4_0)
					rt_rule_entry.rule.hashable = true;

				rt_rule_entry.rule_id = 0;
				rt_rule_entry.rule_id = (get_client_memptr(eth_client, eth_index)->lan_stats_idx) | 0x200;
				UapiHelper::ruleTtlUpdateSet(rt_rule_entry.rule);
				IPACM_LOG(IPACM_LOG_DEBUG, "ttl_update = %u\n", rt_rule_entry.rule.ttl_update);
				rulesPtr[0] = rt_rule_entry;
				if (!m_routing.AddRoutingRuleExt_v2(&rt_rule)) {
					IPACM_LOG(IPACM_LOG_ERR, "Routing rule addition failed!\n");
					free(rulesPtr);
					return IPACM_FAILURE;
				}
				/* copy ipv4 RT hdl */
				get_client_memptr(eth_client, eth_index)->eth_rt_hdl[tx_index].eth_rt_rule_hdl_v4 = rulesPtr[0].rt_rule_hdl;
				IPACM_LOG(IPACM_LOG_DEBUG, "tx:%d, rt rule id=%x ip-type: %d\n", tx_index, rt_rule_entry.rule_id, iptype);
				get_client_memptr(eth_client, eth_index)->route_rule_set_v4 = true;
				/* Add NAT rules after ipv4 RT rules are set */
				memset(&data, 0, sizeof(data));
				data.if_index = IPACM_Iface::ipacmcfg->iface_table[ipa_if_num].netlink_interface_index;
				data.iptype = IPA_IP_v4;
				data.ipv4_addr = get_client_memptr(eth_client, eth_index)->v4_addr;
				HandleNeighIpAddrAddEvt(&data);
			} else {
				for (v6_num = get_client_memptr(eth_client, eth_index)->route_rule_set_v6;
					v6_num < get_client_memptr(eth_client, eth_index)->ipv6_set; v6_num++) {
					IPACM_LOG(IPACM_LOG_DEBUG, "client(%d): v6 header handle:(0x%x)\n", eth_index,
						get_client_memptr(eth_client, eth_index)->hdr_hdl_v6);
					/* v6 LAN_RT_TBL */
					strlcpy(rt_rule.rt_tbl_name, IPACM_Iface::ipacmcfg->rt_tbl_v6.name,
						sizeof(rt_rule.rt_tbl_name));
					rt_rule.rt_tbl_name[IPA_RESOURCE_NAME_MAX-1] = '\0';
					/* Support QCMAP LAN traffic feature, send to A5 */
					rt_rule_entry.rule.dst = IPA_CLIENT_APPS_LAN_CONS;
					memset(&rt_rule_entry.rule.attrib, 0, sizeof(rt_rule_entry.rule.attrib));
					rt_rule_entry.rule.hdr_hdl = 0;
					rt_rule_entry.rule.attrib.attrib_mask |= IPA_FLT_DST_ADDR;
					rt_rule_entry.rule.attrib.u.v6.dst_addr[0] =
						get_client_memptr(eth_client, eth_index)->v6_addr[v6_num][0];
					rt_rule_entry.rule.attrib.u.v6.dst_addr[1] =
						get_client_memptr(eth_client, eth_index)->v6_addr[v6_num][1];
					rt_rule_entry.rule.attrib.u.v6.dst_addr[2] =
						get_client_memptr(eth_client, eth_index)->v6_addr[v6_num][2];
					rt_rule_entry.rule.attrib.u.v6.dst_addr[3] =
						get_client_memptr(eth_client, eth_index)->v6_addr[v6_num][3];
					rt_rule_entry.rule.attrib.u.v6.dst_addr_mask[0] = 0xFFFFFFFF;
					rt_rule_entry.rule.attrib.u.v6.dst_addr_mask[1] = 0xFFFFFFFF;
					rt_rule_entry.rule.attrib.u.v6.dst_addr_mask[2] = 0xFFFFFFFF;
					rt_rule_entry.rule.attrib.u.v6.dst_addr_mask[3] = 0xFFFFFFFF;
#ifdef FEATURE_IPA_V3
					rt_rule_entry.rule.hashable = true;
#endif
					rt_rule_entry.rule_id = 0;
					rulesPtr[0] = rt_rule_entry;
					if (!m_routing.AddRoutingRuleExt_v2(&rt_rule))
					{
						IPACM_LOG(IPACM_LOG_ERR, "Routing rule addition failed!\n");
						free(rulesPtr);
						return IPACM_FAILURE;
					}
					get_client_memptr(eth_client, eth_index)->eth_rt_hdl[tx_index].eth_rt_rule_hdl_v6[v6_num] =
						rulesPtr[0].rt_rule_hdl;
					IPACM_LOG(IPACM_LOG_DEBUG, "tx:%d, rt rule id=%x ip-type: %d\n", tx_index, rt_rule_entry.rule_id, iptype);
					/*Copy same rule to v6 WAN RT TBL*/
					strlcpy(rt_rule.rt_tbl_name, IPACM_Iface::ipacmcfg->rt_tbl_wan_v6.name,
						sizeof(rt_rule.rt_tbl_name));
					rt_rule.rt_tbl_name[IPA_RESOURCE_NAME_MAX-1] = '\0';
					/* Downlink traffic from Wan iface, directly through IPA */
					rt_rule_entry.rule.dst = tx_prop->tx[tx_index].dst_pipe;
					memcpy(&rt_rule_entry.rule.attrib, &tx_prop->tx[tx_index].attrib,
						sizeof(rt_rule_entry.rule.attrib));
					rt_rule_entry.rule.hdr_hdl = get_client_memptr(eth_client, eth_index)->hdr_hdl_v6;
					rt_rule_entry.rule.attrib.attrib_mask |= IPA_FLT_DST_ADDR;
					rt_rule_entry.rule.attrib.u.v6.dst_addr[0] =
						get_client_memptr(eth_client, eth_index)->v6_addr[v6_num][0];
					rt_rule_entry.rule.attrib.u.v6.dst_addr[1] =
						get_client_memptr(eth_client, eth_index)->v6_addr[v6_num][1];
					rt_rule_entry.rule.attrib.u.v6.dst_addr[2] =
						get_client_memptr(eth_client, eth_index)->v6_addr[v6_num][2];
					rt_rule_entry.rule.attrib.u.v6.dst_addr[3] =
						get_client_memptr(eth_client, eth_index)->v6_addr[v6_num][3];
					rt_rule_entry.rule.attrib.u.v6.dst_addr_mask[0] = 0xFFFFFFFF;
					rt_rule_entry.rule.attrib.u.v6.dst_addr_mask[1] = 0xFFFFFFFF;
					rt_rule_entry.rule.attrib.u.v6.dst_addr_mask[2] = 0xFFFFFFFF;
					rt_rule_entry.rule.attrib.u.v6.dst_addr_mask[3] = 0xFFFFFFFF;
#ifdef FEATURE_IPA_V3
					rt_rule_entry.rule.hashable = true;
#endif
					rt_rule_entry.rule_id = get_client_memptr(eth_client, eth_index)->lan_stats_idx | 0x200;
					UapiHelper::ruleTtlUpdateSet(rt_rule_entry.rule);
					IPACM_LOG(IPACM_LOG_DEBUG, "ttl_update = %u\n", rt_rule_entry.rule.ttl_update);
					rulesPtr[0] = rt_rule_entry;
					if (!m_routing.AddRoutingRuleExt_v2(&rt_rule)) {
						IPACM_LOG(IPACM_LOG_ERR, "Routing rule addition failed!\n");
						free(rulesPtr);
						return IPACM_FAILURE;
					}
					get_client_memptr(eth_client, eth_index)->eth_rt_hdl[tx_index].eth_rt_rule_hdl_v6_wan[v6_num] =
						rulesPtr[0].rt_rule_hdl;
					IPACM_LOG(IPACM_LOG_DEBUG, "tx:%d, rt rule id=%x ip-type: %d\n", tx_index, rt_rule_entry.rule_id, iptype);

					/* Add IPv6CT rules after ipv6 RT rules are set */
					memset(&data, 0, sizeof(data));
					data.if_index = IPACM_Iface::ipacmcfg->iface_table[ipa_if_num].netlink_interface_index;
					data.iptype = IPA_IP_v6;
					memcpy(data.ipv6_addr, get_client_memptr(eth_client, eth_index)->v6_addr[v6_num], sizeof(data.ipv6_addr));
					HandleNeighIpAddrAddEvt(&data);
				}
				get_client_memptr(eth_client, eth_index)->route_rule_set_v6 = get_client_memptr(eth_client, eth_index)->ipv6_set;
            }
        }/* end of for loop */
        free(rulesPtr);
	}
	return IPACM_SUCCESS;
}
#endif

/* handle odu client initial, construct full headers (tx property) */
int IPACM_Lan::handle_odu_hdr_init(uint8_t *mac_addr)
{
	int res = IPACM_SUCCESS, len = 0;
	struct ipa_ioc_copy_hdr sCopyHeader;
	struct ipa_ioc_add_hdr *pHeaderDescriptor = NULL;
	uint32_t cnt;

	IPACM_LOG(IPACM_LOG_INFO, "Received Client MAC %02x:%02x:%02x:%02x:%02x:%02x\n",
					 mac_addr[0], mac_addr[1], mac_addr[2],
					 mac_addr[3], mac_addr[4], mac_addr[5]);

	/* add header to IPA */
	if(tx_prop != NULL)
	{
		len = sizeof(struct ipa_ioc_add_hdr) + (1 * sizeof(struct ipa_hdr_add));
		pHeaderDescriptor = (struct ipa_ioc_add_hdr *)calloc(1, len);
		if (pHeaderDescriptor == NULL)
		{
			IPACM_LOG(IPACM_LOG_ERR, "calloc failed to allocate pHeaderDescriptor\n");
			return IPACM_FAILURE;
		}

		/* copy partial header for v4*/
		for (cnt=0; cnt<tx_prop->num_tx_props; cnt++)
		{
				 if(tx_prop->tx[cnt].ip==IPA_IP_v4)
				 {
								IPACM_LOG(IPACM_LOG_DEBUG,"Got partial v4-header name from %d tx props\n", cnt);
								memset(&sCopyHeader, 0, sizeof(sCopyHeader));
								memcpy(sCopyHeader.name,
											tx_prop->tx[cnt].hdr_name,
											 sizeof(sCopyHeader.name));
								IPACM_LOG(IPACM_LOG_DEBUG,"header name: %s in tx:%d\n", sCopyHeader.name,cnt);
								if (m_header.CopyHeader(&sCopyHeader) == false)
								{
									perror("ioctl copy header failed");
									IPACM_LOG(IPACM_LOG_ERR, "ioctl copy header failed\n");
									res = IPACM_FAILURE;
									goto fail;
								}
								IPACM_LOG(IPACM_LOG_DEBUG,"header length: %d, paritial: %d\n", sCopyHeader.hdr_len, sCopyHeader.is_partial);
								if (sCopyHeader.hdr_len > IPA_HDR_MAX_SIZE)
								{
									IPACM_LOG(IPACM_LOG_INFO, "header oversize\n");
									res = IPACM_FAILURE;
									goto fail;
								}
								else
								{
									memcpy(pHeaderDescriptor->hdr[0].hdr,
												 sCopyHeader.hdr,
												 sCopyHeader.hdr_len);
								}
								/* copy client mac_addr to partial header */
								if (sCopyHeader.is_eth2_ofst_valid)
								{
									memcpy(&pHeaderDescriptor->hdr[0].hdr[sCopyHeader.eth2_ofst],
											 mac_addr,
											 IPA_MAC_ADDR_SIZE);
								}
								/* replace src mac to bridge mac_addr if any  */
								if (IPACM_Iface::ipacmcfg->ipa_bridge_enable)
								{
									memcpy(&pHeaderDescriptor->hdr[0].hdr[sCopyHeader.eth2_ofst+IPA_MAC_ADDR_SIZE],
											IPACM_Iface::ipacmcfg->bridge_mac,
											IPA_MAC_ADDR_SIZE);
									IPACM_LOG(IPACM_LOG_DEBUG, "device is in bridge mode \n");
								}

								pHeaderDescriptor->commit = true;
								pHeaderDescriptor->num_hdrs = 1;

								memset(pHeaderDescriptor->hdr[0].name, 0,
											 sizeof(pHeaderDescriptor->hdr[0].name));
								strlcpy(pHeaderDescriptor->hdr[0].name, IPA_ODU_HDR_NAME_v4, sizeof(pHeaderDescriptor->hdr[0].name));
								pHeaderDescriptor->hdr[0].hdr_len = sCopyHeader.hdr_len;
								pHeaderDescriptor->hdr[0].type = sCopyHeader.type;
								pHeaderDescriptor->hdr[0].hdr_hdl = -1;
								pHeaderDescriptor->hdr[0].is_partial = 0;
								pHeaderDescriptor->hdr[0].status = -1;

					 if (m_header.AddHeader(pHeaderDescriptor) == false ||
							pHeaderDescriptor->hdr[0].status != 0)
					 {
						IPACM_LOG(IPACM_LOG_ERR, "ioctl IPA_IOC_ADD_HDR failed: %d\n", pHeaderDescriptor->hdr[0].status);
						res = IPACM_FAILURE;
						goto fail;
					 }

					ODU_hdr_hdl_v4 = pHeaderDescriptor->hdr[0].hdr_hdl;
					ipv4_header_set = true ;
					IPACM_LOG(IPACM_LOG_INFO, " ODU v4 full header name:%s header handle:(0x%x)\n",
										 pHeaderDescriptor->hdr[0].name,
												 ODU_hdr_hdl_v4);
					break;
				 }
		}


		/* copy partial header for v6*/
		for (cnt=0; cnt<tx_prop->num_tx_props; cnt++)
		{
			if(tx_prop->tx[cnt].ip==IPA_IP_v6)
			{

				IPACM_LOG(IPACM_LOG_DEBUG,"Got partial v6-header name from %d tx props\n", cnt);
				memset(&sCopyHeader, 0, sizeof(sCopyHeader));
				memcpy(sCopyHeader.name,
						tx_prop->tx[cnt].hdr_name,
							sizeof(sCopyHeader.name));

				IPACM_LOG(IPACM_LOG_DEBUG,"header name: %s in tx:%d\n", sCopyHeader.name,cnt);
				if (m_header.CopyHeader(&sCopyHeader) == false)
				{
					perror("ioctl copy header failed");
					IPACM_LOG(IPACM_LOG_ERR, "ioctl copy header failed\n");
					res = IPACM_FAILURE;
					goto fail;
				}

				IPACM_LOG(IPACM_LOG_DEBUG,"header length: %d, paritial: %d\n", sCopyHeader.hdr_len, sCopyHeader.is_partial);
				if (sCopyHeader.hdr_len > IPA_HDR_MAX_SIZE)
				{
					IPACM_LOG(IPACM_LOG_INFO, "header oversize\n");
					res = IPACM_FAILURE;
					goto fail;
				}
				else
				{
					memcpy(pHeaderDescriptor->hdr[0].hdr,
							sCopyHeader.hdr,
								sCopyHeader.hdr_len);
				}

				/* copy client mac_addr to partial header */
				if (sCopyHeader.is_eth2_ofst_valid)
				{
					memcpy(&pHeaderDescriptor->hdr[0].hdr[sCopyHeader.eth2_ofst],
					 mac_addr,
					 IPA_MAC_ADDR_SIZE);
				}
				/* replace src mac to bridge mac_addr if any  */
				if (IPACM_Iface::ipacmcfg->ipa_bridge_enable)
				{
					memcpy(&pHeaderDescriptor->hdr[0].hdr[sCopyHeader.eth2_ofst+IPA_MAC_ADDR_SIZE],
							IPACM_Iface::ipacmcfg->bridge_mac,
							IPA_MAC_ADDR_SIZE);
					IPACM_LOG(IPACM_LOG_DEBUG, "device is in bridge mode \n");
				}

				pHeaderDescriptor->commit = true;
				pHeaderDescriptor->num_hdrs = 1;

				memset(pHeaderDescriptor->hdr[0].name, 0,
					 sizeof(pHeaderDescriptor->hdr[0].name));

				strlcpy(pHeaderDescriptor->hdr[0].name, IPA_ODU_HDR_NAME_v6, sizeof(pHeaderDescriptor->hdr[0].name));
				pHeaderDescriptor->hdr[0].hdr_len = sCopyHeader.hdr_len;
				pHeaderDescriptor->hdr[0].type = sCopyHeader.type;
				pHeaderDescriptor->hdr[0].hdr_hdl = -1;
				pHeaderDescriptor->hdr[0].is_partial = 0;
				pHeaderDescriptor->hdr[0].status = -1;

				if (m_header.AddHeader(pHeaderDescriptor) == false ||
						pHeaderDescriptor->hdr[0].status != 0)
				{
					IPACM_LOG(IPACM_LOG_ERR, "ioctl IPA_IOC_ADD_HDR failed: %d\n", pHeaderDescriptor->hdr[0].status);
					res = IPACM_FAILURE;
					goto fail;
				}
				ODU_hdr_hdl_v6 = pHeaderDescriptor->hdr[0].hdr_hdl;
				ipv6_header_set = true ;
				IPACM_LOG(IPACM_LOG_INFO, " ODU v4 full header name:%s header handle:(0x%x)\n",
									 pHeaderDescriptor->hdr[0].name,
											 ODU_hdr_hdl_v6);
				break;
			}
		}
	}
fail:
	free(pHeaderDescriptor);
	return res;
}


/* handle odu default route rule configuration */
int IPACM_Lan::handle_odu_route_add()
{
	/* add default WAN route */
	struct ipa_ioc_add_rt_rule *rt_rule;
	struct ipa_rt_rule_add *rt_rule_entry;
	uint32_t tx_index;
	const int NUM = 1;

	if(tx_prop == NULL)
	{
	  IPACM_LOG(IPACM_LOG_DEBUG, "No tx properties, ignore default route setting\n");
	  return IPACM_SUCCESS;
	}

	rt_rule = (struct ipa_ioc_add_rt_rule *)
		 calloc(1, sizeof(struct ipa_ioc_add_rt_rule) +
						NUM * sizeof(struct ipa_rt_rule_add));

	if (!rt_rule)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Error Locate ipa_ioc_add_rt_rule memory...\n");
		return IPACM_FAILURE;
	}

	rt_rule->commit = 1;
	rt_rule->num_rules = (uint8_t)NUM;


	IPACM_LOG(IPACM_LOG_DEBUG, "WAN table created %s \n", rt_rule->rt_tbl_name);
	rt_rule_entry = &rt_rule->rules[0];
	rt_rule_entry->at_rear = true;

	for (tx_index = 0; tx_index < iface_query->num_tx_props; tx_index++)
	{

		if (IPA_IP_v4 == tx_prop->tx[tx_index].ip)
		{
			strlcpy(rt_rule->rt_tbl_name, IPACM_Iface::ipacmcfg->rt_tbl_odu_v4.name, sizeof(rt_rule->rt_tbl_name));
			rt_rule_entry->rule.hdr_hdl = ODU_hdr_hdl_v4;
			rt_rule->ip = IPA_IP_v4;
		}
		else
		{
			strlcpy(rt_rule->rt_tbl_name, IPACM_Iface::ipacmcfg->rt_tbl_odu_v6.name, sizeof(rt_rule->rt_tbl_name));
			rt_rule_entry->rule.hdr_hdl = ODU_hdr_hdl_v6;
			rt_rule->ip = IPA_IP_v6;
		}

		rt_rule_entry->rule.dst = tx_prop->tx[tx_index].dst_pipe;
		memcpy(&rt_rule_entry->rule.attrib,
					 &tx_prop->tx[tx_index].attrib,
					 sizeof(rt_rule_entry->rule.attrib));

		rt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_DST_ADDR;
		if (IPA_IP_v4 == tx_prop->tx[tx_index].ip)
		{
			rt_rule_entry->rule.attrib.u.v4.dst_addr      = 0;
			rt_rule_entry->rule.attrib.u.v4.dst_addr_mask = 0;
#ifdef FEATURE_IPA_V3
			rt_rule_entry->rule.hashable = true;
#endif
			if (false == m_routing.AddRoutingRule(rt_rule))
			{
				IPACM_LOG(IPACM_LOG_ERR, "Routing rule addition failed!\n");
				free(rt_rule);
				return IPACM_FAILURE;
			}
			odu_route_rule_v4_hdl[tx_index] = rt_rule_entry->rt_rule_hdl;
			IPACM_LOG(IPACM_LOG_INFO, "Got ipv4 ODU-route rule hdl:0x%x,tx:%d,ip-type: %d \n",
						 odu_route_rule_v4_hdl[tx_index],
						 tx_index,
						 IPA_IP_v4);
		}
		else
		{
			rt_rule_entry->rule.attrib.u.v6.dst_addr[0] = 0;
			rt_rule_entry->rule.attrib.u.v6.dst_addr[1] = 0;
			rt_rule_entry->rule.attrib.u.v6.dst_addr[2] = 0;
			rt_rule_entry->rule.attrib.u.v6.dst_addr[3] = 0;
			rt_rule_entry->rule.attrib.u.v6.dst_addr_mask[0] = 0;
			rt_rule_entry->rule.attrib.u.v6.dst_addr_mask[1] = 0;
			rt_rule_entry->rule.attrib.u.v6.dst_addr_mask[2] = 0;
			rt_rule_entry->rule.attrib.u.v6.dst_addr_mask[3] = 0;
#ifdef FEATURE_IPA_V3
			rt_rule_entry->rule.hashable = true;
#endif
			if (false == m_routing.AddRoutingRule(rt_rule))
			{
				IPACM_LOG(IPACM_LOG_ERR, "Routing rule addition failed!\n");
				free(rt_rule);
				return IPACM_FAILURE;
			}
			odu_route_rule_v6_hdl[tx_index] = rt_rule_entry->rt_rule_hdl;
			IPACM_LOG(IPACM_LOG_INFO, "Set ipv6 ODU-route rule hdl for v6_lan_table:0x%x,tx:%d,ip-type: %d \n",
					odu_route_rule_v6_hdl[tx_index],
					tx_index,
					IPA_IP_v6);
		}
	}
	free(rt_rule);
	return IPACM_SUCCESS;
}

/* handle odu default route rule deletion */
int IPACM_Lan::handle_odu_route_del()
{
	uint32_t tx_index;

	if(tx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_INFO, "No tx properties, ignore delete default route setting\n");
		return IPACM_SUCCESS;
	}

	for (tx_index = 0; tx_index < iface_query->num_tx_props; tx_index++)
	{
		if (tx_prop->tx[tx_index].ip == IPA_IP_v4)
		{
			IPACM_LOG(IPACM_LOG_INFO, "Tx:%d, ip-type: %d match ip-type: %d, RT-rule deleted\n",
					tx_index, tx_prop->tx[tx_index].ip,IPA_IP_v4);

			if (m_routing.DeleteRoutingHdl(odu_route_rule_v4_hdl[tx_index], IPA_IP_v4)
					== false)
			{
				IPACM_LOG(IPACM_LOG_ERR, "IP-family:%d, Routing rule(hdl:0x%x) deletion failed with tx_index %d!\n", IPA_IP_v4, odu_route_rule_v4_hdl[tx_index], tx_index);
				return IPACM_FAILURE;
			}
		}
		else
		{
			IPACM_LOG(IPACM_LOG_INFO, "Tx:%d, ip-type: %d match ip-type: %d, RT-rule deleted\n",
					tx_index, tx_prop->tx[tx_index].ip,IPA_IP_v6);

			if (m_routing.DeleteRoutingHdl(odu_route_rule_v6_hdl[tx_index], IPA_IP_v6)
					== false)
			{
				IPACM_LOG(IPACM_LOG_ERR, "IP-family:%d, Routing rule(hdl:0x%x) deletion failed with tx_index %d!\n", IPA_IP_v6, odu_route_rule_v6_hdl[tx_index], tx_index);
				return IPACM_FAILURE;
			}
		}
	}

	return IPACM_SUCCESS;
}

/*handle eth client del mode*/
int IPACM_Lan::handle_eth_client_down_evt(uint8_t *mac_addr, uint16_t vlan_id, ipacm_event_data_all *data)
{
	int clt_indx;
	uint32_t tx_index;
	int num_eth_client_tmp = num_eth_client;
	int num_v6;
#ifdef FEATURE_IPACM_PER_CLIENT_STATS
	struct wan_ioctl_lan_client_info *client_info;
#endif
	int j = 0, idx = 0;

	IPACM_LOG(IPACM_LOG_DEBUG, "total client: %d\n", num_eth_client_tmp);

	if (rx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Rx prop is NULL, return\n");
		return IPACM_SUCCESS;
	}

	clt_indx = get_eth_client_index(mac_addr, vlan_id);
	if (clt_indx == IPACM_INVALID_INDEX)
	{
		IPACM_LOG(IPACM_LOG_WARN, "eth client not attached\n");
		return IPACM_SUCCESS;
	}

	/*for vlan down scenarios data should be NULL*/
	if ((data != NULL) &&  (get_client_memptr(eth_client, clt_indx)->ipv4_set &&
		get_client_memptr(eth_client, clt_indx)->v4_addr &&
		data->ipv4_addr))
	{
		if (data->ipv4_addr != get_client_memptr(eth_client, clt_indx)->v4_addr)
		{
			IPACM_LOG(IPACM_LOG_WARN, "IPv4 address not matching, do not delete: %d\n", clt_indx);
			return IPACM_FAILURE;
		}
	}

	/* First reset NAT rules and then route rules */
	HandleNeighIpAddrDelEvt(
		get_client_memptr(eth_client, clt_indx)->ipv4_set,
		get_client_memptr(eth_client, clt_indx)->v4_addr,
		get_client_memptr(eth_client, clt_indx)->ipv6_set,
		get_client_memptr(eth_client, clt_indx)->v6_addr);

	if (delete_eth_rtrules(clt_indx, IPA_IP_v4))
	{
		IPACM_LOG(IPACM_LOG_ERR, "unbale to delete ecm-client v4 route rules for index: %d\n", clt_indx);
		return IPACM_FAILURE;
	}

	if (delete_eth_rtrules(clt_indx, IPA_IP_v6))
	{
		IPACM_LOG(IPACM_LOG_ERR, "unbale to delete ecm-client v6 route rules for index: %d\n", clt_indx);
		return IPACM_FAILURE;
	}

	/* Delete eth client header */
	if(get_client_memptr(eth_client, clt_indx)->ipv4_header_set == true)
	{
		if (m_header.DeleteHeaderHdl(get_client_memptr(eth_client, clt_indx)->hdr_hdl_v4)
				== false)
		{
			return IPACM_FAILURE;
		}
		get_client_memptr(eth_client, clt_indx)->ipv4_header_set = false;
	}

	if(get_client_memptr(eth_client, clt_indx)->ipv6_header_set == true)
	{
		if (m_header.DeleteHeaderHdl(get_client_memptr(eth_client, clt_indx)->hdr_hdl_v6)
				== false)
		{
			return IPACM_FAILURE;
		}
		get_client_memptr(eth_client, clt_indx)->ipv6_header_set = false;
	}

#ifdef FEATURE_IPACM_PER_CLIENT_STATS
	if (get_client_memptr(eth_client, clt_indx)->ipv4_ul_rules_set == true)
	{
		if (delete_uplink_filter_rule_per_client(IPA_IP_v4, get_client_memptr(eth_client, clt_indx)->mac))
		{
			IPACM_LOG(IPACM_LOG_ERR, "unbale to delete uplink v4 filter rules for index: %d\n", clt_indx);
			return IPACM_FAILURE;
		}
	}

	if (get_client_memptr(eth_client, clt_indx)->ipv6_ul_rules_set == true)
	{
		if (delete_uplink_filter_rule_per_client(IPA_IP_v6, get_client_memptr(eth_client, clt_indx)->mac))
		{
			IPACM_LOG(IPACM_LOG_ERR, "unbale to delete uplink v6 filter rules for index: %d\n", clt_indx);
			return IPACM_FAILURE;
		}
	}
#endif

	/* Reset ip_set to 0*/
	get_client_memptr(eth_client, clt_indx)->ipv4_set = false;
	get_client_memptr(eth_client, clt_indx)->ipv6_set = 0;
	get_client_memptr(eth_client, clt_indx)->ipv4_header_set = false;
	get_client_memptr(eth_client, clt_indx)->ipv6_header_set = false;
	get_client_memptr(eth_client, clt_indx)->route_rule_set_v4 = false;
	get_client_memptr(eth_client, clt_indx)->route_rule_set_v6 = 0;
	get_client_memptr(eth_client, clt_indx)->if_index = 0;
	get_client_memptr(eth_client, clt_indx)->if_index_set = false;
#ifdef FEATURE_VLAN_MPDN
	get_client_memptr(eth_client, clt_indx)->vlan_id = 0;
	memset(get_client_memptr(eth_client, clt_indx)->client_backhaul_prefix, 0, 2 * sizeof(uint32_t));
#endif
#ifdef FEATURE_IPACM_PER_CLIENT_STATS
	get_client_memptr(eth_client, clt_indx)->ipv4_ul_rules_set = false;
	get_client_memptr(eth_client, clt_indx)->ipv6_ul_rules_set = false;
	if (get_client_memptr(eth_client, clt_indx)->lan_stats_idx != -1)
	{
		/* Clear the lan client info. */
		client_info = (struct wan_ioctl_lan_client_info *)malloc(sizeof(struct wan_ioctl_lan_client_info));
		if (client_info == NULL)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Unable to allocate memory\n");
			return IPACM_FAILURE;
		}
		memset(client_info, 0, sizeof(struct wan_ioctl_lan_client_info));
		if (ipa_if_cate == LAN_IF)
		{
			client_info->device_type = IPACM_CLIENT_DEVICE_TYPE_USB;
		}
		else if (ipa_if_cate == ODU_IF && is_odu == true)
		{
				client_info->device_type = IPACM_CLIENT_DEVICE_TYPE_ODU;
		}
		else if (ipa_if_cate == ODU_IF)
		{
			client_info->device_type = IPACM_CLIENT_DEVICE_TYPE_ETH;
		}
		memcpy(client_info->mac,
				get_client_memptr(eth_client, clt_indx)->mac,
				IPA_MAC_ADDR_SIZE);
		client_info->client_init = 0;
		client_info->client_idx = get_client_memptr(eth_client, clt_indx)->lan_stats_idx;
		client_info->ul_src_pipe = (enum ipa_client_type) IPA_CLIENT_MAX;
#ifdef IPA_HW_FNR_STATS
		if (IPACM_Iface::ipacmcfg->hw_fnr_stats_support)
		{
			client_info->ul_cnt_idx = get_client_memptr(eth_client, clt_indx)->ul_cnt_idx;
			client_info->dl_cnt_idx = get_client_memptr(eth_client, clt_indx)->dl_cnt_idx;
			get_client_memptr(eth_client, clt_indx)->ul_cnt_idx = -1;
			{
				get_client_memptr(eth_client, clt_indx)->dl_cnt_idx = -1;
			}
			get_client_memptr(eth_client, clt_indx)->index_populated = false;
			pthread_mutex_lock(&IPACM_Iface::ipacmcfg->cnt_idx_lock);
			if (IPACM_Iface::ipacmcfg->reset_cnt_idx(client_info->ul_cnt_idx, false))
				IPACM_LOG(IPACM_LOG_ERR, "Failed to reset counter index %u\n", client_info->ul_cnt_idx);
			pthread_mutex_unlock(&IPACM_Iface::ipacmcfg->cnt_idx_lock);
		}
#endif //IPA_HW_FNR_STATS
		if (rx_prop)
		{
			client_info->ul_src_pipe = rx_prop->rx[0].src_pipe;
		}
		clear_lan_client_info(client_info);
		free(client_info);
	}
	get_client_memptr(eth_client, clt_indx)->lan_stats_idx = -1;
	memset(get_client_memptr(eth_client, clt_indx)->wan_ul_fl_rule_hdl_v4, 0, MAX_WAN_UL_FILTER_RULES * sizeof(uint32_t));
	memset(get_client_memptr(eth_client, clt_indx)->wan_ul_fl_rule_hdl_v6, 0, MAX_WAN_UL_FILTER_RULES * sizeof(uint32_t));
#endif

	for (; clt_indx < num_eth_client_tmp - 1; clt_indx++)
	{
		memcpy(get_client_memptr(eth_client, clt_indx)->mac,
					 get_client_memptr(eth_client, (clt_indx + 1))->mac,
					 IPA_MAC_ADDR_SIZE);

		get_client_memptr(eth_client, clt_indx)->hdr_hdl_v4 = get_client_memptr(eth_client, (clt_indx + 1))->hdr_hdl_v4;
		get_client_memptr(eth_client, clt_indx)->hdr_hdl_v6 = get_client_memptr(eth_client, (clt_indx + 1))->hdr_hdl_v6;
		get_client_memptr(eth_client, clt_indx)->v4_addr = get_client_memptr(eth_client, (clt_indx + 1))->v4_addr;

		get_client_memptr(eth_client, clt_indx)->ipv4_set = get_client_memptr(eth_client, (clt_indx + 1))->ipv4_set;
		get_client_memptr(eth_client, clt_indx)->ipv6_set = get_client_memptr(eth_client, (clt_indx + 1))->ipv6_set;
		get_client_memptr(eth_client, clt_indx)->ipv4_header_set = get_client_memptr(eth_client, (clt_indx + 1))->ipv4_header_set;
		get_client_memptr(eth_client, clt_indx)->ipv6_header_set = get_client_memptr(eth_client, (clt_indx + 1))->ipv6_header_set;

		get_client_memptr(eth_client, clt_indx)->route_rule_set_v4 = get_client_memptr(eth_client, (clt_indx + 1))->route_rule_set_v4;
		get_client_memptr(eth_client, clt_indx)->route_rule_set_v6 = get_client_memptr(eth_client, (clt_indx + 1))->route_rule_set_v6;

		get_client_memptr(eth_client, clt_indx)->if_index = get_client_memptr(eth_client, clt_indx + 1)->if_index;
		get_client_memptr(eth_client, clt_indx)->if_index_set = get_client_memptr(eth_client, clt_indx + 1)->if_index_set;

#ifdef FEATURE_VLAN_MPDN
		get_client_memptr(eth_client, clt_indx)->vlan_id = get_client_memptr(eth_client, (clt_indx + 1))->vlan_id;
		get_client_memptr(eth_client, clt_indx)->client_backhaul_prefix[0] = get_client_memptr(eth_client, (clt_indx + 1))->client_backhaul_prefix[0];
		get_client_memptr(eth_client, clt_indx)->client_backhaul_prefix[1] = get_client_memptr(eth_client, (clt_indx + 1))->client_backhaul_prefix[1];
#endif

        for (num_v6=0;num_v6< get_client_memptr(eth_client, clt_indx)->ipv6_set;num_v6++)
	    {
		    get_client_memptr(eth_client, clt_indx)->v6_addr[num_v6][0] = get_client_memptr(eth_client, (clt_indx + 1))->v6_addr[num_v6][0];
		    get_client_memptr(eth_client, clt_indx)->v6_addr[num_v6][1] = get_client_memptr(eth_client, (clt_indx + 1))->v6_addr[num_v6][1];
		    get_client_memptr(eth_client, clt_indx)->v6_addr[num_v6][2] = get_client_memptr(eth_client, (clt_indx + 1))->v6_addr[num_v6][2];
		    get_client_memptr(eth_client, clt_indx)->v6_addr[num_v6][3] = get_client_memptr(eth_client, (clt_indx + 1))->v6_addr[num_v6][3];
        }

		for (tx_index = 0; tx_index < iface_query->num_tx_props; tx_index++)
		{
			get_client_memptr(eth_client, clt_indx)->eth_rt_hdl[tx_index].eth_rt_rule_hdl_v4 =
				 get_client_memptr(eth_client, (clt_indx + 1))->eth_rt_hdl[tx_index].eth_rt_rule_hdl_v4;

			for(num_v6=0;num_v6< get_client_memptr(eth_client, clt_indx)->route_rule_set_v6;num_v6++)
			{
			  get_client_memptr(eth_client, clt_indx)->eth_rt_hdl[tx_index].eth_rt_rule_hdl_v6[num_v6] =
			   	 get_client_memptr(eth_client, (clt_indx + 1))->eth_rt_hdl[tx_index].eth_rt_rule_hdl_v6[num_v6];
			  get_client_memptr(eth_client, clt_indx)->eth_rt_hdl[tx_index].eth_rt_rule_hdl_v6_wan[num_v6] =
			   	 get_client_memptr(eth_client, (clt_indx + 1))->eth_rt_hdl[tx_index].eth_rt_rule_hdl_v6_wan[num_v6];
		    }
		}

#ifdef FEATURE_IPACM_PER_CLIENT_STATS
		for (j = 0; j < rx_prop->num_rx_props && j < IPA_MAX_NUM_PROPS * 2; j++)
		{
			idx = j;
			if (IPA_IP_v4 == rx_prop->rx[j].ip)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Re-install rules at idx %d\n", idx);
				memcpy(get_client_memptr(eth_client, clt_indx)->wan_ul_fl_rule_hdl_v4[idx/2],
				get_client_memptr(eth_client, clt_indx + 1)->wan_ul_fl_rule_hdl_v4[idx/2],
				MAX_WAN_UL_FILTER_RULES * sizeof(uint32_t));
			}

			if (IPA_IP_v6 == rx_prop->rx[j].ip)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Re-install rules at idx %d\n", idx);
				memcpy(get_client_memptr(eth_client, clt_indx)->wan_ul_fl_rule_hdl_v6[idx/2],
					get_client_memptr(eth_client, clt_indx + 1)->wan_ul_fl_rule_hdl_v6[idx/2],
					MAX_WAN_UL_FILTER_RULES * sizeof(uint32_t));
			}
#endif
		}

#ifdef FEATURE_IPACM_PER_CLIENT_STATS
		get_client_memptr(eth_client, clt_indx)->lan_stats_idx =
			get_client_memptr(eth_client, clt_indx + 1)->lan_stats_idx;
#ifdef IPA_HW_FNR_STATS
		get_client_memptr(eth_client, clt_indx)->ul_cnt_idx =
			get_client_memptr(eth_client, clt_indx + 1)->ul_cnt_idx;
		get_client_memptr(eth_client, clt_indx)->dl_cnt_idx =
			get_client_memptr(eth_client, clt_indx + 1)->dl_cnt_idx;
		get_client_memptr(eth_client, clt_indx)->index_populated =
			get_client_memptr(eth_client, clt_indx + 1)->index_populated;
#endif //IPA_HW_FNR_STATS
#endif
	}

#ifdef FEATURE_IPACM_PER_CLIENT_STATS
	get_client_memptr(eth_client, clt_indx)->lan_stats_idx = -1;
#ifdef IPA_HW_FNR_STATS
	get_client_memptr(eth_client, clt_indx)->ul_cnt_idx = -1;
	get_client_memptr(eth_client, clt_indx)->dl_cnt_idx = -1;
	get_client_memptr(eth_client, clt_indx)->index_populated = false;
#endif
	memset(get_client_memptr(eth_client, clt_indx)->wan_ul_fl_rule_hdl_v4, 0, MAX_WAN_UL_FILTER_RULES * sizeof(uint32_t));
	memset(get_client_memptr(eth_client, clt_indx)->wan_ul_fl_rule_hdl_v6, 0, MAX_WAN_UL_FILTER_RULES * sizeof(uint32_t));
#endif
	IPACM_LOG(IPACM_LOG_DEBUG, " %d eth client deleted successfully \n", num_eth_client);
	num_eth_client = num_eth_client - 1;
	IPACM_LOG(IPACM_LOG_INFO, " Number of eth client: %d\n", num_eth_client);

	/* Del RM dependency */
	if(num_eth_client == 0)
	{
		if(IPACM_Iface::ipacmcfg->GetIPAVer() >= IPA_HW_None && IPACM_Iface::ipacmcfg->GetIPAVer() < IPA_HW_v4_0)
		{
			/* Delete corresponding ipa_rm_resource_name of TX-endpoint after delete all IPV4V6 RT-rule*/
			IPACM_LOG(IPACM_LOG_DEBUG, "dev %s delete producer dependency\n", dev_name);
			if (tx_prop != NULL)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "depend Got pipe %d rm index : %d \n", tx_prop->tx[0].dst_pipe, IPACM_Iface::ipacmcfg->ipa_client_rm_map_tbl[tx_prop->tx[0].dst_pipe]);
				IPACM_Iface::ipacmcfg->DelRmDepend(IPACM_Iface::ipacmcfg->ipa_client_rm_map_tbl[tx_prop->tx[0].dst_pipe]);
			}
		}
	}

	return IPACM_SUCCESS;
}

#ifdef FEATURE_VLAN_MPDN
/* handle LINK DOWN of a physical IF in vlan mode */
int IPACM_Lan::handle_vlan_phys_if_down()
{
	int xlat_pdn_ctx_id;
        int i = 0;

	if (rx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Rx prop is NULL, return\n");
		return IPACM_SUCCESS;
	}

#ifdef FEATURE_SOCKSv5
	/* socksv5 case */
	if (IPACM_Iface::ipacmcfg->ipacm_socksv5_enable)
	{
		if(IPACM_Wan::isWanUP(ipa_if_num) || IPACM_Wan::isVlanWanUP())
		{
			if(del_ul_flt_rules(IPA_IP_v4))
			{
				return IPACM_FAILURE;
			}
		}
		if(IPACM_Wan::isWanUP_V6(ipa_if_num) || IPACM_Wan::isVlanWanUP_V6())
		{
			/* reset usb-client ipv6 rt-rules */
			handle_lan_client_reset_rt(IPA_IP_v6);

			if(del_ul_flt_rules(IPA_IP_v6))
			{
				return IPACM_FAILURE;
			}
		}
	}
#endif //FEATURE_SOCKSv5


	if(del_ul_flt_rules(IPA_IP_v4))
	{
		return IPACM_FAILURE;
	}

	/* reset usb-client ipv6 rt-rules */
	handle_lan_client_reset_rt(IPA_IP_v6);

	if(del_ul_flt_rules(IPA_IP_v6))
	{
		return IPACM_FAILURE;
	}

	/* notify once per each mux ID per each ip type */
	for(int i = 0; i < IPA_MAX_NUM_HW_PDNS; i++)
	{
		if(v4_mux_up[i].mux_id)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "notifying flt removed for mux %d, ipv4\n", v4_mux_up[i].mux_id);
			notify_flt_removed(v4_mux_up[i].mux_id);
			xlat_pdn_ctx_id = get_pdn_xlat_ctx(v4_mux_up[i].mux_id, 0);
			if (xlat_pdn_ctx_id != -1)
			{
				if (delete_mdpn_ul_xlat_filter_rule(v4_mux_up[i].mux_id)) //need to remove all associated with the mux
				{
					IPACM_LOG(IPACM_LOG_ERR, "Failed to delete xlat rules \n");
				}
				remove_pdn_xlat_ctx(v4_mux_up[i].mux_id);
			}
			v4_mux_up[i].mux_id = 0;
			v4_mux_up[i].VID_cnt = 0;
			memset(v4_mux_up[i].associated_VIDs, 0, sizeof(v4_mux_up[i].associated_VIDs[0]) * IPA_MAX_NUM_SW_PDNS);
		}

		if(v6_mux_up[i].mux_id)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "notifying flt removed for mux %d, ipv6\n", v6_mux_up[i].mux_id);
			notify_flt_removed(v6_mux_up[i].mux_id);
			v6_mux_up[i].mux_id = 0;
			v6_mux_up[i].VID_cnt = 0;
			memset(v6_mux_up[i].associated_VIDs, 0, sizeof(v6_mux_up[i].associated_VIDs[0]) * IPA_MAX_NUM_SW_PDNS);
		}
	}

		/* currently support only all vlans switch to STA or LTE, not partial vlans */
	for(i = 0; i < IPA_MAX_NUM_OFFLOAD_VLANS; i++)
        {
                if((vlan_sta_info[i].vlan_id != 0) && (vlan_sta_info[i].v4_flt_hdl != 0) && rx_prop)
                {
                        IPACM_LOG(IPACM_LOG_DEBUG, "Deleting filter rule for vlan_id %d during iface down\n",vlan_sta_info[i].vlan_id);
                        if (m_filtering.DeleteFilteringHdls(&vlan_sta_info[i].v4_flt_hdl, IPA_IP_v4, 1) == false)
                        {
                                IPACM_LOG(IPACM_LOG_ERR, "Error Adding RuleTable(1) to Filtering, aborting...\n");
                                return IPACM_FAILURE;
                        }
                        IPACM_Iface::ipacmcfg->decreaseFltRuleCount(rx_prop->rx[0].src_pipe, IPA_IP_v4, 1);
                        vlan_sta_info[i].v4_flt_hdl = 0;
                        vlan_sta_info[i].vlan_id = 0;
                }
        }

	IPACM_LOG(IPACM_LOG_DEBUG, "Complete deletion of STA BH IPV4\n");

        for(i = 0; i < IPA_MAX_NUM_OFFLOAD_VLANS; i++)
        {
                if((vlan_sta_info[i].v6_flt_hdl > 0) && rx_prop)
                {
                        if (!m_filtering.DeleteFilteringHdls(&vlan_sta_info[i].v6_flt_hdl, IPA_IP_v6, 1))
                        {
                                IPACM_LOG(IPACM_LOG_ERR, "Error Deleting last default flt rule, aborting...\n");
                                return IPACM_FAILURE;
                        }
                        IPACM_Iface::ipacmcfg->decreaseFltRuleCount(rx_prop->rx[0].src_pipe, IPA_IP_v6, 1);
                        dft_v6fl_rule_hdl[0][m_ipv6_default_filterting_rules_count[0] + i] = 0;
                        vlan_sta_info[i].v6_flt_hdl = 0;
                        vlan_sta_info[i].vlan_id = 0;
                }
        }

	IPACM_LOG(IPACM_LOG_DEBUG, "Complete deletion of STA BH IPV6\n");

        return IPACM_SUCCESS;
}
#endif

/*handle LAN iface down event*/
int IPACM_Lan::handle_down_evt()
{
	int i;
	int res = IPACM_SUCCESS;
#ifdef FEATURE_IPACM_PER_CLIENT_STATS
/* Link down event */
	struct wan_ioctl_lan_client_info *client_info;
#endif
	list<l2tp_client_info>::iterator it;
	ipacm_cmd_q_data evt_data;
	ipacm_event_data_all *data_all;

	int idx = 0;
	int j = 0;

	IPACM_LOG(IPACM_LOG_INFO, "lan handle_down_evt\n \n");

	if(NULL == rx_prop)
	{
		IPACM_LOG(IPACM_LOG_ERR, "ERR: rx_props is invalid\n");
		return IPACM_FAILURE;
	}

#ifdef FEATURE_IPACM_UL_FIREWALL
	/* Clear IPv6 UL firewall rules: LAN pipe frag, catch all and FW rules if installed */
	if (ip_type != IPA_IP_v4)
		delete_uplink_filter_rule_ul(&iface_ul_firewall);
#endif

	if (IPACM_Iface::ipacmcfg->ipacm_qos_enable)
	{
		delete_all_client_qos_rules();
	}

	if (ipa_if_cate == ODU_IF)
	{
		/* delete ODU default RT rules */
		if (IPACM_Iface::ipacmcfg->ipacm_odu_embms_enable == true)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "eMBMS enable, delete eMBMS DL RT rule\n");
			handle_odu_route_del();
		}

		/* delete full header */
		if (ipv4_header_set)
		{
			if (m_header.DeleteHeaderHdl(ODU_hdr_hdl_v4)
					== false)
			{
					IPACM_LOG(IPACM_LOG_WARN, "ODU ipv4 header delete fail\n");
					res = IPACM_FAILURE;
					goto fail;
			}
			IPACM_LOG(IPACM_LOG_DEBUG, "ODU ipv4 header delete success\n");
		}

		if (ipv6_header_set)
		{
			if (m_header.DeleteHeaderHdl(ODU_hdr_hdl_v6)
					== false)
			{
				IPACM_LOG(IPACM_LOG_WARN, "ODU ipv6 header delete fail\n");
				res = IPACM_FAILURE;
				goto fail;
			}
			IPACM_LOG(IPACM_LOG_DEBUG, "ODU ipv6 header delete success\n");
		}
#ifdef FEATURE_SOCKSv5
		/* clean up socksv5 v6-rules*/
		del_socksv5_flt_rule();
#endif
	}

#ifdef FEATURE_L2TP
	if((IPACM_Iface::ipacmcfg->ipacm_l2tp_enable == IPACM_L2TP_E2E) &&
		ipa_if_cate == ODU_IF)
	{
		if(m_header.DeleteHeaderProcCtx(l2tp_ul_hdr_proc_ctx_hdl) == false)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Failed to delete l2tp ul hdr proc ctx.\n");
			res = IPACM_FAILURE;
			goto fail;
		}

		if(m_header.DeleteHeaderHdl(l2tp_ul_dummy_hdr_hdl) == false)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Failed to delete l2tp ul dummy hdr.\n");
			res = IPACM_FAILURE;
			goto fail;
		}
	}
#endif

	/* no iface address up, directly close iface*/
	if (ip_type == IPACM_IP_NULL)
	{
		goto fail;
	}

#ifdef FEATURE_VLAN_MPDN
	if(IPACM_Iface::ipacmcfg->iface_in_vlan_mode(dev_name))
	{
		if(handle_vlan_phys_if_down())
		{
			IPACM_LOG(IPACM_LOG_ERR, "Failed to handle IF down (vlan mode)\n");
			res = IPACM_FAILURE;
			goto fail;
		}
	}
	else
#endif
	{
		/* delete wan filter rule */
		if(IPACM_Wan::isWanUP(ipa_if_num))
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "LAN IF goes down, backhaul type %d\n", IPACM_Wan::backhaul_is_sta_mode);
			handle_wan_down(IPACM_Wan::backhaul_is_sta_mode);
		}

		if(IPACM_Wan::isWanUP_V6(ipa_if_num))
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "LAN IF goes down, backhaul type %d\n", IPACM_Wan::backhaul_is_sta_mode);
			handle_wan_down_v6(IPACM_Wan::backhaul_is_sta_mode);
		}
	}

	for (j = 0; j < rx_prop->num_rx_props / 2 && j < IPA_MAX_NUM_PROPS; j++)
	{
		idx = j * 2;
		IPACM_LOG(IPACM_LOG_DEBUG, "Delete rules at idx %d\n", idx);

		/* Delete v4 filtering rules */
		if (ip_type != IPA_IP_v6 && rx_prop != NULL)
		{
			if(m_filtering.DeleteFilteringHdls(ipv4_icmp_flt_rule_hdl[j], IPA_IP_v4, NUM_IPV4_ICMP_FLT_RULE) == false)
			{
				IPACM_LOG(IPACM_LOG_ERR, "Error Deleting ICMPv4 Filtering Rule, aborting...\n");
				res = IPACM_FAILURE;
				goto fail;
			}
			IPACM_Iface::ipacmcfg->decreaseFltRuleCount(rx_prop->rx[idx].src_pipe, IPA_IP_v4, NUM_IPV4_ICMP_FLT_RULE);

			if(dft_v4fl_rule_hdl[j][0] != 0)
			{
					if (m_filtering.DeleteFilteringHdls(dft_v4fl_rule_hdl[j], IPA_IP_v4,
							IPV4_DEFAULT_FILTERTING_RULES) == false)
					{
						IPACM_LOG(IPACM_LOG_ERR, "Error Deleting Filtering Rule, aborting...\n");
						res = IPACM_FAILURE;
						goto fail;
					}
					IPACM_Iface::ipacmcfg->decreaseFltRuleCount(rx_prop->rx[idx].src_pipe, IPA_IP_v4, IPV4_DEFAULT_FILTERTING_RULES);
			}

			if(m_filtering.DeleteFilteringHdls(private_fl_rule_hdl[j], IPA_IP_v4, num_wan_subnet_rules[j]) == false)
			{
				IPACM_LOG(IPACM_LOG_ERR, "Error deleting private subnet IPv4 flt rules.\n");
				res = IPACM_FAILURE;
				goto fail;
			}
			IPACM_Iface::ipacmcfg->decreaseFltRuleCount(rx_prop->rx[idx].src_pipe, IPA_IP_v4, num_wan_subnet_rules[j]);
			num_wan_subnet_rules[j] = 0;
			IPACM_LOG(IPACM_LOG_DEBUG, "Deleted private subnet v4 filter rules successfully.\n");

			if(m_filtering.DeleteFilteringHdls(&tcp_syn_flt_rule_hdl[j][IPA_IP_v4], IPA_IP_v4, 1) == false) {
				IPACM_LOG(IPACM_LOG_ERR, "Error deleting tcp syn flt rule, aborting...\n");
				res = IPACM_FAILURE;
				goto fail;
			}
			IPACM_Iface::ipacmcfg->decreaseFltRuleCount(rx_prop->rx[idx].src_pipe, IPA_IP_v4, 1);
			IPACM_LOG(IPACM_LOG_DEBUG, "Deleted TCP syn v4 filter rules successfully.\n");
		}
		IPACM_LOG(IPACM_LOG_DEBUG, "Finished delete default iface ipv4 filtering rules \n \n");

		/* Delete v6 filtering rules */
		if (ip_type != IPA_IP_v4 && rx_prop != NULL)
		{
			if(m_filtering.DeleteFilteringHdls(ipv6_icmp_flt_rule_hdl[j], IPA_IP_v6, NUM_IPV6_ICMP_FLT_RULE) == false)
			{
				IPACM_LOG(IPACM_LOG_ERR, "Error Deleting ICMPv6 Filtering Rule, aborting...\n");
				res = IPACM_FAILURE;
				goto fail;
			}
			IPACM_Iface::ipacmcfg->decreaseFltRuleCount(rx_prop->rx[idx].src_pipe, IPA_IP_v6, NUM_IPV6_ICMP_FLT_RULE);
#ifdef FEATURE_VLAN_MPDN
			if(m_filtering.DeleteFilteringHdls(ipv6_prefix_flt_rule_hdl[j], IPA_IP_v6,
				num_wan_prefix_rules[j]) == false)
			{
				IPACM_LOG(IPACM_LOG_ERR, "Error Deleting Filtering, aborting...\n");
				res = IPACM_FAILURE;
				goto fail;
			}
			IPACM_Iface::ipacmcfg->decreaseFltRuleCount(rx_prop->rx[idx].src_pipe, IPA_IP_v6, num_wan_prefix_rules[j]);
			num_wan_prefix_rules[j] = 0;
			IPACM_LOG(IPACM_LOG_DEBUG, "Deleted private prefix v6 filter rules successfully.\n");
#endif

	#ifdef FEATURE_L2TP
			if((IPACM_Iface::ipacmcfg->ipacm_l2tp_enable == IPACM_L2TP_E2E) &&
				ipa_if_cate == ODU_IF)
			{
				if (m_filtering.DeleteFilteringHdls(l2tp_inner_private_subnet_flt_rule_hdl, IPA_IP_v6,
					IPACM_Iface::ipacmcfg->ipa_num_private_subnet) == false)
				{
					IPACM_LOG(IPACM_LOG_ERR, "Error Deleting Filtering Rule, aborting...\n");
					res = IPACM_FAILURE;
					goto fail;
				}
				IPACM_Iface::ipacmcfg->decreaseFltRuleCount(rx_prop->rx[idx].src_pipe, IPA_IP_v6, IPACM_Iface::ipacmcfg->ipa_num_private_subnet);
			}
	#endif

			if (dft_v6fl_rule_hdl[j][0] != 0)
			{
				if (!m_filtering.DeleteFilteringHdls(dft_v6fl_rule_hdl[j], IPA_IP_v6, m_ipv6_default_filterting_rules_count[j]))
				{
					IPACM_LOG(IPACM_LOG_ERR, "Error Adding RuleTable(1) to Filtering, aborting...\n");
					res = IPACM_FAILURE;
					goto fail;
				}
				IPACM_Iface::ipacmcfg->decreaseFltRuleCount(
					rx_prop->rx[idx].src_pipe, IPA_IP_v6, m_ipv6_default_filterting_rules_count[j]);
			}

			if(m_filtering.DeleteFilteringHdls(&tcp_syn_flt_rule_hdl[j][IPA_IP_v6], IPA_IP_v6, 1) == false)
			{
				IPACM_LOG(IPACM_LOG_ERR, "Error deleting tcp syn flt rule, aborting...\n");
				res = IPACM_FAILURE;
				goto fail;
			}

			IPACM_Iface::ipacmcfg->decreaseFltRuleCount(rx_prop->rx[idx].src_pipe, IPA_IP_v6, 1);
			IPACM_LOG(IPACM_LOG_DEBUG, "Deleted TCP syn v6 filter rules successfully.\n");

#ifdef FEATURE_L2TP
			if((IPACM_Iface::ipacmcfg->ipacm_l2tp_enable == IPACM_L2TP ||
				IPACM_Iface::ipacmcfg->ipacm_l2tp_enable == IPACM_L2TP_E2E) &&
				ipa_if_cate == ODU_IF)
			{
#ifdef IPA_L2TP_TUNNEL_UDP
				if(del_l2tp_udp_dflt_flt_rules(l2tp_udp_dflt_flt_rule_hdl) == IPACM_FAILURE)
				{
					IPACM_LOG(IPACM_LOG_ERR, "Error Deleting default L2TP UDP rules, aborting...\n");
					res = IPACM_FAILURE;
					goto fail;
				}
#endif
			}
	#endif
		}
	}
	IPACM_LOG(IPACM_LOG_DEBUG, "Finished delete default iface ipv6 filtering rules \n \n");
	if(ipa_if_cate == ODU_IF && strncmp(dev_name, ETH_INTF, sizeof(dev_name)))
	{
		memset(IPACM_Iface::odu_subnet_fl_rule_hdl, 0, IPA_IP_MAX);
	}
	if (ip_type != IPA_IP_v6)
	{
		if (m_routing.DeleteRoutingHdl(dft_rt_rule_hdl[0], IPA_IP_v4)
				== false)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Routing rule deletion failed!\n");
			res = IPACM_FAILURE;
			goto fail;
		}
	}
	IPACM_LOG(IPACM_LOG_DEBUG, "Finished delete default iface ipv4 rules \n \n");

	/* delete default v6 routing rule */
	if (ip_type != IPA_IP_v4)
	{
		/* may have multiple ipv6 iface-RT rules*/
		for (i = 0; i < 2*num_dft_rt_v6; i++)
		{
			if (m_routing.DeleteRoutingHdl(dft_rt_rule_hdl[MAX_DEFAULT_v4_ROUTE_RULES + i], IPA_IP_v6)
					== false)
			{
				IPACM_LOG(IPACM_LOG_ERR, "Routing rule deletion failed!\n");
				res = IPACM_FAILURE;
				goto fail;
			}
		}
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "Finished delete default iface ipv6 rules \n \n");

	/* free the edm clients cache */
	IPACM_LOG(IPACM_LOG_DEBUG, "Free ecm clients cache\n");

	if(IPACM_Iface::ipacmcfg->GetIPAVer() >= IPA_HW_None && IPACM_Iface::ipacmcfg->GetIPAVer() < IPA_HW_v4_0)
	{
		/* Delete corresponding ipa_rm_resource_name of TX-endpoint after delete all IPV4V6 RT-rule */
		IPACM_LOG(IPACM_LOG_DEBUG, "dev %s delete producer dependency\n", dev_name);
		if (tx_prop != NULL)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "depend Got pipe %d rm index : %d \n", tx_prop->tx[0].dst_pipe, IPACM_Iface::ipacmcfg->ipa_client_rm_map_tbl[tx_prop->tx[0].dst_pipe]);
			IPACM_Iface::ipacmcfg->DelRmDepend(IPACM_Iface::ipacmcfg->ipa_client_rm_map_tbl[tx_prop->tx[0].dst_pipe]);
		}
	}

/* Delete private subnet*/
#ifdef FEATURE_IPA_ANDROID
	if (ip_type != IPA_IP_v6)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "current IPACM private subnet_addr number(%d)\n", IPACM_Iface::ipacmcfg->ipa_num_private_subnet);
		IPACM_LOG(IPACM_LOG_DEBUG, " Delete IPACM private subnet_addr as: 0x%x \n", if_ipv4_subnet);
		if(IPACM_Iface::ipacmcfg->DelPrivateSubnet(if_ipv4_subnet, ipa_if_num) == false)
		{
			IPACM_LOG(IPACM_LOG_ERR, " can't Delete IPACM private subnet_addr as: 0x%x \n", if_ipv4_subnet);
		}
	}

	/* reset the IPA-client pipe enum */
	if(ipa_if_cate != WAN_IF)
	{
		handle_tethering_client(true, IPACM_CLIENT_USB);
	}
#endif /* defined(FEATURE_IPA_ANDROID)*/
fail:
	eth_bridge_post_event(IPA_ETH_BRIDGE_IFACE_DOWN, IPA_IP_MAX, NULL, NULL, NULL);
	/* clean eth-client header, routing rules */
	IPACM_LOG(IPACM_LOG_INFO, "left %d eth clients need to be deleted \n \n", num_eth_client);
	for (i = 0; i < num_eth_client; i++)
	{
		if(is_l2tp_iface == false)
		{
			/* First reset NAT/IPv6CT rules and then route rules */
			HandleNeighIpAddrDelEvt(
				get_client_memptr(eth_client, i)->ipv4_set,
				get_client_memptr(eth_client, i)->v4_addr,
				get_client_memptr(eth_client, i)->ipv6_set,
				get_client_memptr(eth_client, i)->v6_addr);

			if (delete_eth_rtrules(i, IPA_IP_v4))
			{
				IPACM_LOG(IPACM_LOG_ERR, "unbale to delete ecm-client v4 route rules for index %d\n", i);
				res = IPACM_FAILURE;
			}

			if (delete_eth_rtrules(i, IPA_IP_v6))
			{
				IPACM_LOG(IPACM_LOG_ERR, "unbale to delete ecm-client v6 route rules for index %d\n", i);
				res = IPACM_FAILURE;
			}

			IPACM_LOG(IPACM_LOG_DEBUG, "Delete %d client header\n", num_eth_client);

			if(get_client_memptr(eth_client, i)->ipv4_header_set == true)
			{
				if (m_header.DeleteHeaderHdl(get_client_memptr(eth_client, i)->hdr_hdl_v4)
					== false)
				{
					res = IPACM_FAILURE;
				}
			}

			if(get_client_memptr(eth_client, i)->ipv6_header_set == true)
			{
				if (m_header.DeleteHeaderHdl(get_client_memptr(eth_client, i)->hdr_hdl_v6)
						== false)
				{
					res = IPACM_FAILURE;
				}
			}

			get_client_memptr(eth_client, i)->if_index = 0;
			get_client_memptr(eth_client, i)->if_index_set = false;

#ifdef FEATURE_IPACM_PER_CLIENT_STATS
			if (get_client_memptr(eth_client, i)->lan_stats_idx != -1)
			{
				/* Clear the lan client info. */
				client_info = (struct wan_ioctl_lan_client_info *)malloc(sizeof(struct wan_ioctl_lan_client_info));
				if (client_info == NULL)
				{
					IPACM_LOG(IPACM_LOG_ERR, "Unable to allocate memory\n");
					res = IPACM_FAILURE;
				}
				else
				{
					memset(client_info, 0, sizeof(struct wan_ioctl_lan_client_info));
					if (ipa_if_cate == LAN_IF)
					{
						client_info->device_type = IPACM_CLIENT_DEVICE_TYPE_USB;
					}
					else if (ipa_if_cate == ODU_IF && is_odu == true)
					{
						client_info->device_type = IPACM_CLIENT_DEVICE_TYPE_ODU;
					}
					else if (ipa_if_cate == ODU_IF)
					{
						client_info->device_type = IPACM_CLIENT_DEVICE_TYPE_ETH;
					}
					memcpy(client_info->mac,
							get_client_memptr(eth_client, i)->mac,
							IPA_MAC_ADDR_SIZE);
					client_info->client_init = 0;
					client_info->client_idx = get_client_memptr(eth_client, i)->lan_stats_idx;
					client_info->ul_src_pipe = (enum ipa_client_type) IPA_CLIENT_MAX;
#ifdef IPA_HW_FNR_STATS
					if (IPACM_Iface::ipacmcfg->hw_fnr_stats_support)
					{
						client_info->ul_cnt_idx = get_client_memptr(eth_client, i)->ul_cnt_idx;
						client_info->dl_cnt_idx = get_client_memptr(eth_client, i)->dl_cnt_idx;
						get_client_memptr(eth_client, i)->ul_cnt_idx = -1;
						{

							get_client_memptr(eth_client, i)->dl_cnt_idx = -1;
						}
						get_client_memptr(eth_client, i)->index_populated = false;
						pthread_mutex_lock(&IPACM_Iface::ipacmcfg->cnt_idx_lock);
						if (IPACM_Iface::ipacmcfg->reset_cnt_idx(client_info->ul_cnt_idx, false))
							IPACM_LOG(IPACM_LOG_ERR, "Failed to reset counter index %u\n", client_info->ul_cnt_idx);
						pthread_mutex_unlock(&IPACM_Iface::ipacmcfg->cnt_idx_lock);
					}
#endif //IPA_HW_FNR_STATS
					if (rx_prop)
					{
						client_info->ul_src_pipe = rx_prop->rx[0].src_pipe;
					}
					if (clear_lan_client_info(client_info))
					{
						res = IPACM_FAILURE;
					}
					free(client_info);
				}
				get_client_memptr(eth_client, i)->lan_stats_idx = -1;
			}
#endif
		}
#ifdef FEATURE_L2TP
		else
		{
			if(IPACM_Iface::ipacmcfg->ipacm_l2tp_enable == IPACM_L2TP_E2E)
			{
				HandleNeighIpAddrDelEvt(
					get_client_memptr(eth_client, i)->ipv4_set,
					get_client_memptr(eth_client, i)->v4_addr,
					get_client_memptr(eth_client, i)->ipv6_set,
					get_client_memptr(eth_client, i)->v6_addr);

				/* delete dl rules */
#ifdef IPA_L2TP_TUNNEL_UDP
				if (delete_eth_rtrules(i, IPA_IP_v4))
				{
					IPACM_LOG(IPACM_LOG_ERR, "unable to delete ecm-client v4 route rules for index %d\n", i);
					res = IPACM_FAILURE;
				}

				if (delete_eth_rtrules(i, IPA_IP_v6))
				{
					IPACM_LOG(IPACM_LOG_ERR, "unable to delete ecm-client v6 route rules for index %d\n", i);
					res = IPACM_FAILURE;
				}
#endif
				if(get_client_memptr(eth_client, i)->dl_first_pass_rt_rule_hdl &&
						m_routing.DeleteRoutingHdl(get_client_memptr(eth_client, i)->dl_first_pass_rt_rule_hdl, IPA_IP_v4) == false)
				{
					IPACM_LOG(IPACM_LOG_ERR, "Failed to delete first pass rt rule.\n");
					res = IPACM_FAILURE;
				}
				if(get_client_memptr(eth_client, i)->dl_second_pass_rt_rule_hdl &&
						m_routing.DeleteRoutingHdl(get_client_memptr(eth_client, i)->dl_second_pass_rt_rule_hdl, IPA_IP_v6) == false)
				{
					IPACM_LOG(IPACM_LOG_ERR, "Failed to delete second pass rt rule.\n");
					res = IPACM_FAILURE;
				}

				if(get_client_memptr(eth_client, i)->dl_first_pass_hdr_proc_ctx_hdl[IPA_IP_v4] &&
						m_header.DeleteHeaderProcCtx(get_client_memptr(eth_client, i)->dl_first_pass_hdr_proc_ctx_hdl[IPA_IP_v4]) == false)
				{
					IPACM_LOG(IPACM_LOG_ERR, "Failed to delete first pass hdr proc ctx.\n");
					res = IPACM_FAILURE;
				}
#ifdef IPA_L2TP_TUNNEL_UDP
				if(get_client_memptr(eth_client, i)->dl_first_pass_hdr_proc_ctx_hdl[IPA_IP_v6] &&
						m_header.DeleteHeaderProcCtx(get_client_memptr(eth_client, i)->dl_first_pass_hdr_proc_ctx_hdl[IPA_IP_v6]) == false)
				{
					IPACM_LOG(IPACM_LOG_ERR, "Failed to delete first pass hdr proc ctx.\n");
					res = IPACM_FAILURE;
				}
#endif
				if(get_client_memptr(eth_client, i)->dl_first_pass_hdr_hdl[IPA_IP_v4] &&
						m_header.DeleteHeaderHdl(get_client_memptr(eth_client, i)->dl_first_pass_hdr_hdl[IPA_IP_v4]) == false)
				{
					IPACM_LOG(IPACM_LOG_ERR, "Failed to delete first pass hdr.\n");
					res = IPACM_FAILURE;
				}
#ifdef IPA_L2TP_TUNNEL_UDP
				if(get_client_memptr(eth_client, i)->dl_first_pass_hdr_hdl[IPA_IP_v6] &&
						m_header.DeleteHeaderHdl(get_client_memptr(eth_client, i)->dl_first_pass_hdr_hdl[IPA_IP_v6]) == false)
				{
					IPACM_LOG(IPACM_LOG_ERR, "Failed to delete first pass hdr.\n");
					res = IPACM_FAILURE;
				}
#endif
				if(get_client_memptr(eth_client, i)->dl_second_pass_hdr_hdl &&
						m_header.DeleteHeaderHdl(get_client_memptr(eth_client, i)->dl_second_pass_hdr_hdl) == false)
				{
					IPACM_LOG(IPACM_LOG_ERR, "Failed to delete second pass hdr.\n");
					res = IPACM_FAILURE;
				}
				/* delete ul rules */
				if(get_client_memptr(eth_client, i)->ul_first_pass_flt_rule_hdl)
				{
					if(m_filtering.DeleteFilteringHdls(&get_client_memptr(eth_client, i)->ul_first_pass_flt_rule_hdl, IPA_IP_v6, 1) == false)
					{
						IPACM_LOG(IPACM_LOG_ERR, "Failed to delete ul flt rule.\n");
						res = IPACM_FAILURE;
					}
					if (rx_prop)
					{
					    IPACM_Iface::ipacmcfg->decreaseFltRuleCount(rx_prop->rx[0].src_pipe, IPA_IP_v6, 1);
					}
				}
				if(get_client_memptr(eth_client, i)->ul_first_pass_rt_rule_hdl &&
						m_routing.DeleteRoutingHdl(get_client_memptr(eth_client, i)->ul_first_pass_rt_rule_hdl, IPA_IP_v6) == false)
				{
					IPACM_LOG(IPACM_LOG_ERR, "Failed to delete ul rt rule.\n");
					res = IPACM_FAILURE;
				}
#ifdef IPA_L2TP_TUNNEL_UDP
				get_client_memptr(eth_client, i)->ipv4_header_set = false;
				get_client_memptr(eth_client, i)->ipv6_header_set = false;
				get_client_memptr(eth_client, i)->route_rule_set_v4 = false;
				get_client_memptr(eth_client, i)->route_rule_set_v6 = 0;
				get_client_memptr(eth_client, i)->ul_first_pass_rules_set = false;
#endif
			}
		}
#endif
	} /* end of for loop */
#ifdef FEATURE_L2TP
	if(IPACM_Iface::ipacmcfg->ipacm_l2tp_enable == IPACM_L2TP_E2E)
	{
		/* post IPA_DEL_L2TP_CLIENT event */
		for(it = IPACM_Iface::ipacmcfg->l2tp_client.begin(); it != IPACM_Iface::ipacmcfg->l2tp_client.end(); it++)
		{
			memset(&evt_data, 0, sizeof(evt_data));
			data_all = (ipacm_event_data_all *)malloc(sizeof(ipacm_event_data_all));
			if(data_all == NULL)
			{
				IPACM_LOG(IPACM_LOG_ERR, "Unable to allocate memory for event data.\n");
				return IPACM_FAILURE;
			}
			strlcpy(data_all->iface_name, it->client_iface_name, sizeof(data_all->iface_name));
			evt_data.event = IPA_DEL_L2TP_CLIENT;
			evt_data.evt_data = data_all;
			IPACM_EvtDispatcher::PostEvt(&evt_data);
		}
		IPACM_Iface::ipacmcfg->l2tp_client.clear();
		/* clearing l2tp dummy vlan info from Wan and conntrack class */
		IPACM_Iface::ipacmcfg->remove_l2tp_vlan_pdn_mapping();
	}
#endif

#ifdef FEATURE_IPACM_PER_CLIENT_STATS
		/* Reset the lan stats indices belonging to this object. */
		if (IPACM_Iface::ipacmcfg->ipacm_lan_stats_enable)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Resetting lan stats indices. \n");
			reset_lan_stats_index();
		}
#endif

	neigh_cache.clear();
	/* check software routing fl rule hdl */
	if (softwarerouting_act == true && rx_prop != NULL)
	{
		handle_software_routing_disable();
	}

	if (odu_route_rule_v4_hdl != NULL)
	{
		free(odu_route_rule_v4_hdl);
		odu_route_rule_v4_hdl = NULL;
	}
	if (odu_route_rule_v6_hdl != NULL)
	{
		free(odu_route_rule_v6_hdl);
		odu_route_rule_v6_hdl = NULL;
	}

	if (eth_client != NULL)
	{
		free(eth_client);
		eth_client = NULL;
	}

	is_active = false;
	post_del_self_evt();

	return res;
}

/* install UL filter rule from Q6 */
#ifdef FEATURE_VLAN_MPDN
int IPACM_Lan::handle_uplink_filter_rule(ipacm_ext_prop *prop, ipa_ip_type iptype, uint8_t pdn_mux_id, bool notif_only, bool is_xlat)
#else
int IPACM_Lan::handle_uplink_filter_rule(ipacm_ext_prop *prop, ipa_ip_type iptype, uint8_t xlat_mux_id)
#endif
{
	struct ipa_flt_rule_add_v2 flt_rule_entry{}, *rulesPtr = nullptr;
	int len = 0, cnt, ret = IPACM_SUCCESS;
	struct ipa_ioc_add_flt_rule_v2 pFilteringTable{};
	ipa_fltr_installed_notif_req_msg_v01 flt_index;

	int fd = -1;
	int i, j, index, idx = 0;
	uint32_t value = 0, total_rules = 0, v6_xlat_ul_rules = 0;
	bool is_dev_in_vlan_mode=false;
	enum ipa_flt_action action_cache;

	IPACM_LOG(IPACM_LOG_INFO, "Set modem UL flt rules\n");

	/* checking instance ip_type */
	if((iptype != ip_type) && (ip_type != IPA_IP_MAX))
	{
		IPACM_LOG(IPACM_LOG_ERR, "inconsistent iptype. iptype = %d, instance ip_type = %d\n", iptype, ip_type);
		return IPACM_FAILURE;
	}

	if (rx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "ERROR: No rx properties registered for iface %s\n", dev_name);
		return IPACM_SUCCESS;
	}

	if(prop == NULL || prop->num_ext_props <= 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "ERROR: No extended property.\n");
		return IPACM_SUCCESS;
	}

	fd = open(IPA_DEVICE_NAME, O_RDWR);
	if (0 == fd)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed opening %s.\n", IPA_DEVICE_NAME);
		return IPACM_FAILURE;
	}
	if (prop->num_ext_props > MAX_WAN_UL_FILTER_RULES)
	{
		IPACM_LOG(IPACM_LOG_INFO, "number of modem UL rules > MAX_WAN_UL_FILTER_RULES, aborting...\n");
		close(fd);
		return IPACM_FAILURE;
	}

#ifdef FEATURE_VLAN_MPDN
	is_dev_in_vlan_mode = IPACM_Iface::ipacmcfg->iface_in_vlan_mode(dev_name) || IPACM_Iface::ipacmcfg->is_added_vlan_iface(dev_name);
	if (is_dev_in_vlan_mode && IPACM_Iface::ipacmcfg->ipacm_mpdn_enable) {
		IPACM_LOG(IPACM_LOG_DEBUG, "number of xlat rules %d \n", prop->num_v4_xlat_props);
		total_rules = prop->num_ext_props - prop->num_v4_xlat_props;
	}
	else
#endif
		total_rules = prop->num_ext_props;

	/*for IPv6CT enabled mode, duplicate the pass to NAT modem UL rules and change to pass to route for XLAT packets */
	if (iptype == IPA_IP_v6 && IPACM_Iface::ipacmcfg->IsIpv6CTEnabled())
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "IPv6CT is enabled, need pass to route modem UL rules for XLAT packets\n");
		for(i = 0; i < total_rules; i++)
			if(prop->prop[i].action != IPA_PASS_TO_EXCEPTION)
				v6_xlat_ul_rules++;

		total_rules = total_rules + v6_xlat_ul_rules;
		IPACM_LOG(IPACM_LOG_DEBUG, "Need %d additional XLAT rules\n", v6_xlat_ul_rules);
	}

	for (j = 0; j < rx_prop->num_rx_props / 2 && j < IPA_MAX_NUM_PROPS; j++)
	{
		idx = j * 2;
		IPACM_LOG(IPACM_LOG_DEBUG, "Install rules at idx %d\n", idx);

		memset(&flt_index, 0, sizeof(flt_index));
		flt_index.source_pipe_index = ioctl(fd, IPA_IOC_QUERY_EP_MAPPING, rx_prop->rx[idx].src_pipe);
#ifdef FEATURE_IPACM_PER_CLIENT_STATS
		if (tx_prop && IPACM_Iface::ipacmcfg->ipacm_lan_stats_enable)
		{
			flt_index.dst_pipe_id_valid = 1;
			flt_index.dst_pipe_id_len = tx_prop->num_tx_props;
			for (i = 0; i < tx_prop->num_tx_props && i < QMI_IPA_MAX_CLIENT_DST_PIPES; i++)
			{
				flt_index.dst_pipe_id[i] = ioctl(fd, IPA_IOC_QUERY_EP_MAPPING, tx_prop->tx[i].dst_pipe);
			}
		}
#endif
		flt_index.install_status = IPA_QMI_RESULT_SUCCESS_V01;
#ifndef FEATURE_IPA_V3
		flt_index.filter_index_list_len = prop->num_ext_props;
#else /* defined (FEATURE_IPA_V3) */
		flt_index.rule_id_valid = 1;
		flt_index.rule_id_len = total_rules;
#endif
		flt_index.embedded_pipe_index_valid = 1;
		flt_index.embedded_pipe_index = ioctl(fd, IPA_IOC_QUERY_EP_MAPPING, IPA_CLIENT_APPS_LAN_WAN_PROD);
		flt_index.retain_header_valid = 1;
		flt_index.retain_header = 0;
		flt_index.embedded_call_mux_id_valid = 1;
#ifdef FEATURE_VLAN_MPDN
		if (is_xlat &&
			!(is_dev_in_vlan_mode && IPACM_Iface::ipacmcfg->ipacm_mpdn_enable))
		{
			if (IPACM_Iface::ipacmcfg->is_added_vlan_iface(dev_name))
			{
				flt_index.embedded_call_mux_id = pdn_mux_id;
			}
			else
			{
				flt_index.embedded_call_mux_id = IPACM_Iface::ipacmcfg->GetQmapId();
			}
		}
		else
		{
			flt_index.embedded_call_mux_id = pdn_mux_id;
		}
#else
		flt_index.embedded_call_mux_id = IPACM_Iface::ipacmcfg->GetQmapId();
#endif
#ifndef FEATURE_IPA_V3
		IPACM_LOG(IPACM_LOG_DEBUG, "flt_index: src pipe: %d, num of rules: %d, ebd pipe: %d, mux id: %d\n",
			flt_index.source_pipe_index, flt_index.filter_index_list_len, flt_index.embedded_pipe_index, flt_index.embedded_call_mux_id);
#else /* defined (FEATURE_IPA_V3) */
		IPACM_LOG(IPACM_LOG_DEBUG, "flt_index: src pipe: %d, num of rules: %d, ebd pipe: %d, mux id: %d\n",
			flt_index.source_pipe_index, flt_index.rule_id_len, flt_index.embedded_pipe_index, flt_index.embedded_call_mux_id);
#endif
		rulesPtr = reinterpret_cast<decltype(rulesPtr)>(malloc(sizeof(flt_rule_entry) * total_rules));
		if (!rulesPtr) {
			IPACM_LOG(IPACM_LOG_ERR, "malloc failed: %zu\n", sizeof(flt_rule_entry) * total_rules);
			close(fd);
			return IPACM_FAILURE;
		}
		memset(rulesPtr, 0, sizeof(flt_rule_entry) * total_rules);
		pFilteringTable.rules = reinterpret_cast<decltype(pFilteringTable.rules)>(rulesPtr);
		pFilteringTable.commit = 1;
		pFilteringTable.ep = rx_prop->rx[idx].src_pipe;
		pFilteringTable.global = false;
		pFilteringTable.ip = iptype;
		pFilteringTable.num_rules = total_rules;
		pFilteringTable.flt_rule_size = sizeof(flt_rule_entry);
		flt_rule_entry.at_rear = 1;
#ifdef FEATURE_IPA_V3
		if (flt_rule_entry.rule.eq_attrib.ipv4_frag_eq_present)
			flt_rule_entry.at_rear = 0;
#endif
		flt_rule_entry.flt_rule_hdl = -1;
		flt_rule_entry.status = -1;

		flt_rule_entry.rule.retain_hdr = 0;
		flt_rule_entry.rule.to_uc = 0;
		flt_rule_entry.rule.eq_attrib_type = 1;
		if(iptype == IPA_IP_v4)
		{
			if (ipa_if_cate == ODU_IF && IPACM_Wan::isWan_Bridge_Mode())
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "WAN, ODU are in bridge mode \n");
				flt_rule_entry.rule.action = IPA_PASS_TO_ROUTING;
			}
			else
			{
				flt_rule_entry.rule.action = IPA_PASS_TO_SRC_NAT;

				/* NAT block will set the proper MUX ID in the metadata according to the relevant PDN */
				if (((IPACM_Iface::ipacmcfg->GetIPAVer() >= IPA_HW_v4_0) &&
					(ipa_if_cate != WLAN_IF)) ||
					((IPACM_Iface::ipacmcfg->is_added_vlan_iface(dev_name)) &&
					(ipa_if_cate == WLAN_IF)))
					{
						flt_rule_entry.rule.set_metadata = true;
					}
			}
		}
		else if(iptype == IPA_IP_v6)
		{
#ifdef FEATURE_IPV6_NAT
			/* for v6 nat, second pass should go directly to RT block */
			if(IPACM_Iface::ipacmcfg->ipv6_nat_enable)
				flt_rule_entry.rule.action = IPA_PASS_TO_ROUTING;
			else
#endif
            {
				flt_rule_entry.rule.action = IPACM_Iface::ipacmcfg->IsIpv6CTEnabled()?
					IPA_PASS_TO_SRC_NAT : IPA_PASS_TO_ROUTING;

					IPACM_LOG(IPACM_LOG_DEBUG, "IPV6CT Filter action:%d\n",flt_rule_entry.rule.action);
				}
		}
		else
		{
			IPACM_LOG(IPACM_LOG_ERR, "IP type is not expected.\n");
			ret = IPACM_FAILURE;
			goto fail;
		}


		IPACM_LOG(IPACM_LOG_DEBUG, "Filter action set to :%d\n",flt_rule_entry.rule.action);

		index = IPACM_Iface::ipacmcfg->getFltRuleCount(rx_prop->rx[idx].src_pipe, iptype);

		/* cache the flt action */
		action_cache = flt_rule_entry.rule.action;
		for( cnt=i=0; cnt < prop->num_ext_props && i < total_rules; cnt++ )
		{
			memcpy(&flt_rule_entry.rule.eq_attrib,
				   &prop->prop[cnt].eq_attrib,
				   sizeof(prop->prop[cnt].eq_attrib));

			/* Populate the flt rule action from ext_prop */
			if (prop->prop[cnt].action == IPA_PASS_TO_EXCEPTION)
			{
				/* Override the rule action if Q6 can't handle it, go A7 exception */
				flt_rule_entry.rule.action = prop->prop[cnt].action;
				flt_rule_entry.rule.rt_tbl_idx = 0;
				IPACM_LOG(IPACM_LOG_DEBUG, "Override rule index %d to act: %d, rt_tbl_idx: %d to %d\n",
						   cnt, flt_rule_entry.rule.action,
						   prop->prop[cnt].rt_tbl_idx,
						   flt_rule_entry.rule.rt_tbl_idx);
			}
			else
			{
				/* restore the rule action */
				flt_rule_entry.rule.action = action_cache;
				flt_rule_entry.rule.rt_tbl_idx = prop->prop[cnt].rt_tbl_idx;
				IPACM_LOG(IPACM_LOG_DEBUG, "Restore rule index %d to act: %d, rt_tbl_idx: %d \n",
						   cnt, flt_rule_entry.rule.action,
						   flt_rule_entry.rule.rt_tbl_idx);
				UapiHelper::ruleTtlUpdateSet(flt_rule_entry.rule);
				IPACM_LOG(IPACM_LOG_DEBUG, "ttl_update = %u\n", flt_rule_entry.rule.ttl_update);
			}

#ifndef FEATURE_VLAN_MPDN
			/* Handle XLAT configuration */
			if ((iptype == IPA_IP_v4) && prop->prop[cnt].is_xlat_rule && (xlat_mux_id != 0))
			{
				/* fill the value of meta-data */
				value = xlat_mux_id;
				flt_rule_entry.rule.eq_attrib.metadata_meq32_present = 1;
				flt_rule_entry.rule.eq_attrib.metadata_meq32.offset = 0;
				flt_rule_entry.rule.eq_attrib.metadata_meq32.value = (value & 0xFF) << 16;
				flt_rule_entry.rule.eq_attrib.metadata_meq32.mask = 0x00FF0000;
				IPACM_LOG(IPACM_LOG_DEBUG, "xlat meta-data is modified for rule: %d has index %d with xlat_mux_id: %d\n",
						cnt, index, xlat_mux_id);
			}
#else
			/* Handle XLAT configuration */
			if ((iptype == IPA_IP_v4) && prop->prop[cnt].is_xlat_rule && (pdn_mux_id != 0) && is_xlat)
			{
				/* For vlan mpdn xlat rules will be installed with vlan id as metadata */
				if ((is_dev_in_vlan_mode && IPACM_Iface::ipacmcfg->ipacm_mpdn_enable) || IPACM_Iface::ipacmcfg->is_added_vlan_iface(dev_name)) {
					IPACM_LOG(IPACM_LOG_DEBUG, "skip xlat mpdn rule id %d ext prop no. %d i %d\n",
						prop->prop[cnt].rule_id, cnt, i);
					continue;
				}

				/* fill the value of meta-data */
				value = pdn_mux_id;
				flt_rule_entry.rule.eq_attrib.metadata_meq32_present = 1;
				flt_rule_entry.rule.eq_attrib.metadata_meq32.offset = 0;
				flt_rule_entry.rule.eq_attrib.metadata_meq32.value = (value & 0xFF) << 16;
				flt_rule_entry.rule.eq_attrib.metadata_meq32.mask = 0x00FF0000;
				IPACM_LOG(IPACM_LOG_DEBUG, "xlat meta-data is modified for rule: %d has index %d with xlat_mux_id: %d\n",
						cnt, index, pdn_mux_id);
			}
#endif
#ifdef FEATURE_IPA_V3
			flt_rule_entry.rule.hashable = prop->prop[cnt].is_rule_hashable;
			flt_rule_entry.rule.rule_id = prop->prop[cnt].rule_id;
			if(rx_prop->rx[idx].attrib.attrib_mask & IPA_FLT_META_DATA)	//turn on meta-data equation
			{
				flt_rule_entry.rule.eq_attrib.rule_eq_bitmap |= (1<<9);
				flt_rule_entry.rule.eq_attrib.metadata_meq32_present = 1;
				flt_rule_entry.rule.eq_attrib.metadata_meq32.offset = 0;
				flt_rule_entry.rule.eq_attrib.metadata_meq32.value |= rx_prop->rx[idx].attrib.meta_data;
				flt_rule_entry.rule.eq_attrib.metadata_meq32.mask |= rx_prop->rx[idx].attrib.meta_data_mask;
			}
#endif
			rulesPtr[i] = flt_rule_entry;

			IPACM_LOG(IPACM_LOG_DEBUG, "Modem UL filtering rule %d has index %d installed at %d\n", cnt, index, i);
#ifndef FEATURE_IPA_V3
			flt_index.filter_index_list[cnt].filter_index = index;
			flt_index.filter_index_list[cnt].filter_handle = prop->prop[cnt].filter_hdl;
#else /* defined (FEATURE_IPA_V3) */
			flt_index.rule_id[i] = prop->prop[cnt].rule_id;
#endif
			index++;
			i++;

			//for IPv6CT enabled and XLAT, add a duplicate rule above that will let XLAT packets go to routing instead of NAT
			if (iptype == IPA_IP_v6 && IPACM_Iface::ipacmcfg->IsIpv6CTEnabled() &&
				flt_rule_entry.rule.action!= IPA_PASS_TO_EXCEPTION)
			{
				//duplicate the old rule to new index
				rulesPtr[i] = flt_rule_entry;

				//change old rule to pass to route and non hashable
				flt_rule_entry.rule.action = IPA_PASS_TO_ROUTING;
				flt_rule_entry.rule.hashable = false;

				//add the eth header equation for v4 to the old rule
				int meq32_n = flt_rule_entry.rule.eq_attrib.num_offset_meq_32;

				if (meq32_n + 1 > IPA_IPFLTR_NUM_MEQ_32_EQNS)
				{
					IPACM_LOG(IPACM_LOG_ERR, "Can't add another meq_32 equation to this rule\n");
					rulesPtr[cnt] = flt_rule_entry;
					continue;
				}

				flt_rule_entry.rule.eq_attrib.offset_meq_32[meq32_n].offset = -4;
				flt_rule_entry.rule.eq_attrib.offset_meq_32[meq32_n].mask = 0xFFFF;
				flt_rule_entry.rule.eq_attrib.offset_meq_32[meq32_n].value = ETH_P_IP;

				//Add the bitmap that will point to the new meq32 eq
				if (meq32_n == 0)
					flt_rule_entry.rule.eq_attrib.rule_eq_bitmap |= (1<<5);
				else
					flt_rule_entry.rule.eq_attrib.rule_eq_bitmap |= (1<<6);

				flt_rule_entry.rule.eq_attrib.num_offset_meq_32++;

				//overwrite the old rule and increment the rule count
				rulesPtr[i - 1] = flt_rule_entry;
				index++;
				i++;
			}
		}

		if(false == m_filtering.SendFilteringRuleIndex(&flt_index))
		{
			IPACM_LOG(IPACM_LOG_ERR, "Error sending filtering rule index, aborting...\n");
			ret = IPACM_FAILURE;
			goto fail;
		}
#ifdef FEATURE_VLAN_MPDN
		if(notif_only)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "UL filtering rules already installed for %s, only sent notification for modem (mux %d)\n",
				dev_name, pdn_mux_id);
			ret = IPACM_SUCCESS;
			goto finish_notif;
		}
		else
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "this is the first PDN for dev %s, commiting modem UL rules, mux %d\n", dev_name, pdn_mux_id);
		}
#endif
#ifdef FEATURE_IPACM_PER_CLIENT_STATS
		if (IPACM_Iface::ipacmcfg->ipacm_lan_stats_enable == false)
#endif
		{
			if(!m_filtering.addRules(&pFilteringTable))
			{
				IPACM_LOG(IPACM_LOG_ERR, "Error Adding RuleTable to Filtering, aborting...\n");
				ret = IPACM_FAILURE;
				goto fail;
			}
			else
			{
				if(iptype == IPA_IP_v4)
				{
					for(i=0; i<pFilteringTable.num_rules; i++)
					{
						wan_ul_fl_rule_hdl_v4[j][num_wan_ul_fl_rule_v4[j]] =  rulesPtr[i].flt_rule_hdl;
						num_wan_ul_fl_rule_v4[j]++;
						/*Map for dynamic insertion of xlat rules */
						if (is_dev_in_vlan_mode && IPACM_Iface::ipacmcfg->ipacm_mpdn_enable)
						{
							xlat_ctx.ul_rule_id_hdl_map[j][i].rule_id =  rulesPtr[i].rule.rule_id;
							xlat_ctx.ul_rule_id_hdl_map[j][i].flt_hdl =  rulesPtr[i].flt_rule_hdl;
						}
					}
					IPACM_Iface::ipacmcfg->increaseFltRuleCount(rx_prop->rx[idx].src_pipe, iptype,
					pFilteringTable.num_rules);
				}
				else if(iptype == IPA_IP_v6)
				{
					for(i=0; i<pFilteringTable.num_rules; i++)
					{
						wan_ul_fl_rule_hdl_v6[j][num_wan_ul_fl_rule_v6[j]] =  rulesPtr[i].flt_rule_hdl;
						num_wan_ul_fl_rule_v6[j]++;
					}
					IPACM_Iface::ipacmcfg->increaseFltRuleCount(rx_prop->rx[idx].src_pipe, iptype,
						pFilteringTable.num_rules);
				}
				else
				{
					IPACM_LOG(IPACM_LOG_ERR, "IP type is not expected.\n");
					goto fail;
				}
			}
		}
#ifdef FEATURE_IPACM_PER_CLIENT_STATS
		else
		{
			/*per client stats will be disabled when vlan is enabled */
			if(iptype == IPA_IP_v4)
			{
				num_wan_ul_fl_rule_v4[j] = pFilteringTable.num_rules;
			}
			else if(iptype == IPA_IP_v6)
			{
				num_wan_ul_fl_rule_v6[j] = pFilteringTable.num_rules;
			}
			else
			{
				IPACM_LOG(IPACM_LOG_ERR, "IP type is not expected.\n");
				goto fail;
			}

		}
#endif
		/* Clean-up each QoS rx-pipe */
		if (rulesPtr){
			free(rulesPtr);
			rulesPtr = NULL;
			pFilteringTable.rules = NULL;
		}
	}
fail:
finish_notif:
	if (rulesPtr){
		free(rulesPtr);
		rulesPtr = NULL;
		pFilteringTable.rules = NULL;
	}
	close(fd);
	return ret;
}

#ifdef FEATURE_IPACM_UL_FIREWALL
void IPACM_Lan::change_to_network_order(ipa_ip_type iptype, ipa_rule_attrib* attrib)
{
	if(attrib == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Attribute pointer is NULL.\n");
		return;
	}

	if(iptype == IPA_IP_v6)
	{
		int i;
		for(i=0; i<4; i++)
		{
			attrib->u.v6.src_addr[i] = htonl(attrib->u.v6.src_addr[i]);
			attrib->u.v6.src_addr_mask[i] = htonl(attrib->u.v6.src_addr_mask[i]);
			attrib->u.v6.dst_addr[i] = htonl(attrib->u.v6.dst_addr[i]);
			attrib->u.v6.dst_addr_mask[i] = htonl(attrib->u.v6.dst_addr_mask[i]);
		}
	}
	else
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "IP type is not IPv6, do nothing: %d\n", iptype);
	}

	return;
}

/* clean UL firewall filter rules (IPv6 only) from LAN prod pipe, Q6 rules handled separately*/
int IPACM_Lan::delete_uplink_filter_rule_ul(ul_firewall_t *ul_firewall)
{
	uint32_t *flt_rule_hdls = NULL;
	int num_of_rules = 0;
	if (rx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "No rx properties registered for iface %s\n", dev_name);
		return IPACM_SUCCESS;
	}

	IPACM_LOG(IPACM_LOG_INFO, "Deleting UL firewall rules for pipe (%d)\n", rx_prop->rx[0].src_pipe);
#ifdef FEATURE_VLAN_MPDN
	if(ul_firewall->num_ul_frag_installed)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "deleting %d UL frag flt rules\n", ul_firewall->num_ul_frag_installed);
		if (ul_firewall->num_ul_frag_installed > IPA_MAX_NUM_HW_PDNS)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Invalid number of UL fragment rules\n");
			return IPACM_FAILURE;
		}
		flt_rule_hdls = ul_firewall->ul_frag_handle;
		if(m_filtering.DeleteFilteringHdls(flt_rule_hdls, IPA_IP_v6, ul_firewall->num_ul_frag_installed) == false)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Error deleting IPv6 UL frag filtering rules.\n");
			return IPACM_FAILURE;
		}
		IPACM_Iface::ipacmcfg->decreaseFltRuleCount(rx_prop->rx[0].src_pipe, IPA_IP_v6, ul_firewall->num_ul_frag_installed);
		ul_firewall->num_ul_frag_installed = 0;
	}
	else
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "no UL frag flt rules were installed\n");
	}
#else
	if (true == ul_firewall->ul_frag_installed)
	{
		flt_rule_hdls = &ul_firewall->ul_frag_handle;

		if (m_filtering.DeleteFilteringHdls(flt_rule_hdls, IPA_IP_v6, 1) == false)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Error deleting IPv6 UL frag filtering rules.\n");
			return IPACM_FAILURE;
		}
		ul_firewall->ul_frag_installed = false;
		IPACM_Iface::ipacmcfg->decreaseFltRuleCount(rx_prop->rx[0].src_pipe, IPA_IP_v6, 1);
		IPACM_LOG(IPACM_LOG_DEBUG, "Frag deleted successfully\n");
	}
#endif

	if (ul_firewall->num_ul_firewall_installed && 
		ul_firewall->num_ul_firewall_installed < IPACM_MAX_FIREWALL_ENTRIES)
	{
		flt_rule_hdls = ul_firewall->ul_firewall_handle;
		if (m_filtering.DeleteFilteringHdls(flt_rule_hdls,
					IPA_IP_v6, ul_firewall->num_ul_firewall_installed) == false)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Error Deleting UL Filtering rules, aborting...\n");
			return IPACM_FAILURE;
		}
		IPACM_Iface::ipacmcfg->decreaseFltRuleCount(rx_prop->rx[0].src_pipe,
			IPA_IP_v6,
			ul_firewall->num_ul_firewall_installed);
		IPACM_LOG(IPACM_LOG_DEBUG, "%d num UL rules on pipe (%d) deleted successfully\n",
			ul_firewall->num_ul_firewall_installed,
			rx_prop->rx[0].src_pipe);
	}
	else if (ul_firewall->num_ul_firewall_installed > IPACM_MAX_FIREWALL_ENTRIES)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "The number of ul firewall rules exceed limit.\n");
	}
	else
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "No UL Firewall filter rule to delete\n");
	}
	memset(ul_firewall, 0, sizeof (ul_firewall_t));
	return IPACM_SUCCESS;
}

/* Send UL firewall WhiteListing rules to Q6 */
int IPACM_Lan::install_wan_firewall_rule_ul(bool enable, int vid, int num_of_ul_rules)
{
	int len, res = IPACM_SUCCESS;
	uint8_t mux_id = 0;
	ipa_ioc_add_flt_rule *pFilteringTable_v6 = NULL;

	mux_id = IPACM_Iface::ipacmcfg->GetQmapId();
	if (rx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "No rx properties registered for iface %s\n", dev_name);
		return IPACM_FAILURE;
	}
#ifdef FEATURE_VLAN_MPDN
	if(vid && IPACM_Wan::GetMuxByVid(vid, &mux_id, IPA_IP_v6))
	{
		IPACM_LOG(IPACM_LOG_ERR, "failed getting mux for vid %d\n", vid);
		return IPACM_FAILURE;
	}
#endif

	/* Not considering is_sw_routing and embm is on or off */

	if (num_of_ul_rules >= 0)
	{
		len = sizeof(struct ipa_ioc_add_flt_rule) + num_of_ul_rules * sizeof(struct ipa_flt_rule_add);
		pFilteringTable_v6 = (struct ipa_ioc_add_flt_rule*)malloc(len);

		IPACM_LOG(IPACM_LOG_DEBUG, "Total number of WAN UL filtering rule for IPv6 is %d : mux_id (%d), vid (%d)\n", num_of_ul_rules,
			mux_id, vid);

		if (pFilteringTable_v6 == NULL)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Error Locate ipa_flt_rule_add memory...\n");
			return IPACM_FAILURE;
		}
		memset(pFilteringTable_v6, 0, len);
		pFilteringTable_v6->commit = 1;
		pFilteringTable_v6->ep = rx_prop->rx[0].src_pipe;
		pFilteringTable_v6->global = false;
		pFilteringTable_v6->ip = IPA_IP_v6;
		pFilteringTable_v6->num_rules = (uint8_t)num_of_ul_rules;

		memcpy(pFilteringTable_v6->rules, IPACM_Wan::firewall_flt_rule_v6_ul, num_of_ul_rules * sizeof(ipa_flt_rule_add));
	}
	if (false == m_filtering.AddWanULFilteringRule(pFilteringTable_v6, mux_id, enable))
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to install WAN UL filtering table.\n");
		res = IPACM_FAILURE;
		goto fail;
	}

fail:
	if (pFilteringTable_v6 != NULL)
	{
		free (pFilteringTable_v6);
	}
	return res;
}

/* Config UL frag firewall filter rules */
int IPACM_Lan::config_wan_frag_firewall_rule_ul_ex(ul_firewall_t *ul_firewall, int vid)
{
	struct ipa_flt_rule_add flt_rule_entry;
	int len = 0, index, rule_v6_ul = 0;
	uint32_t *flt_rule_hdls = NULL;

	if (rx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "No rx properties registered for iface %s\n", dev_name);
		return IPACM_SUCCESS;
	}

	if (ipacmcfg->IsIpv6CTEnabled())
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "The fragment rule already installed. Nothing to do\n");
		return IPACM_SUCCESS;
	}
#ifdef FEATURE_VLAN_MPDN
	uint8_t mux_id = 0;
	if(IPACM_Wan::GetMuxByVid(vid, &mux_id, IPA_IP_v6))
	{
		IPACM_LOG(IPACM_LOG_ERR, "couldn't get MUX for VID %d, dev %s\n", vid, dev_name);
		return IPACM_FAILURE;
	}
#endif

	/* Frag rule installation */
	/* construct ipa_ioc_add_flt_rule with 1 frag rule */
	ipa_ioc_add_flt_rule *m_pFilteringTable = NULL;
	len = sizeof(struct ipa_ioc_add_flt_rule) + 1 * sizeof(struct ipa_flt_rule_add);
	m_pFilteringTable = (struct ipa_ioc_add_flt_rule *)calloc(1, len);

	if (!m_pFilteringTable)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Error Locate ipa_flt_rule_add memory...\n");
		return IPACM_FAILURE;
	}

	memset(m_pFilteringTable, 0, len);

	m_pFilteringTable->commit = 1;
	m_pFilteringTable->ep = rx_prop->rx[0].src_pipe;
	m_pFilteringTable->global = false;
	m_pFilteringTable->ip = IPA_IP_v6;
	m_pFilteringTable->num_rules = (uint8_t)1;

	memset(&flt_rule_entry, 0, sizeof(struct ipa_flt_rule_add));
	flt_rule_entry.at_rear = false;
	flt_rule_entry.rule.hashable = false;
	flt_rule_entry.flt_rule_hdl = -1;
	flt_rule_entry.status = -1;
	flt_rule_entry.rule.action = IPA_PASS_TO_EXCEPTION;
	flt_rule_entry.rule.attrib.attrib_mask |= IPA_FLT_FRAGMENT;
#ifdef FEATURE_VLAN_MPDN
	uint32_t v6_prefix[2];
	if(IPACM_Wan::GetV6PrefixByVid(vid, v6_prefix))
	{
		IPACM_LOG(IPACM_LOG_ERR, "couldn't get v6 prefix for vid %d\n", vid);
		free(m_pFilteringTable);
		return IPACM_FAILURE;
	}
	flt_rule_entry.rule.attrib.attrib_mask |= IPA_FLT_SRC_ADDR;
	flt_rule_entry.rule.attrib.u.v6.src_addr[0] = v6_prefix[0];
	flt_rule_entry.rule.attrib.u.v6.src_addr[1] = v6_prefix[1];
	flt_rule_entry.rule.attrib.u.v6.src_addr[2] = 0x0;
	flt_rule_entry.rule.attrib.u.v6.src_addr[3] = 0x0;
	flt_rule_entry.rule.attrib.u.v6.src_addr_mask[0] = 0xFFFFFFFF;
	flt_rule_entry.rule.attrib.u.v6.src_addr_mask[1] = 0xFFFFFFFF;
	flt_rule_entry.rule.attrib.u.v6.src_addr_mask[2] = 0x0;
	flt_rule_entry.rule.attrib.u.v6.src_addr_mask[3] = 0x0;
#endif

	memcpy(&(m_pFilteringTable->rules[0]), &flt_rule_entry, sizeof(struct ipa_flt_rule_add));

	if (false == m_filtering.AddFilteringRule(m_pFilteringTable))
	{
		IPACM_LOG(IPACM_LOG_ERR, "Error Adding RuleTable(0) to Filtering, aborting...\n");
		free(m_pFilteringTable);
		return IPACM_FAILURE;
	}
	else
	{
		IPACM_Iface::ipacmcfg->increaseFltRuleCount(m_pFilteringTable->ep, IPA_IP_v6, 1);
		IPACM_LOG(IPACM_LOG_INFO, "flt rule hdl0=0x%x, status=0x%x\n", m_pFilteringTable->rules[0].flt_rule_hdl, m_pFilteringTable->rules[0].status);
	}
#ifdef FEATURE_VLAN_MPDN
	ul_firewall->ul_frag_handle[ul_firewall->num_ul_frag_installed] = m_pFilteringTable->rules[0].flt_rule_hdl;
	ul_firewall->num_ul_frag_installed++;
#else
	ul_firewall->ul_frag_handle = m_pFilteringTable->rules[0].flt_rule_hdl;
	ul_firewall->ul_frag_installed = true;
#endif
	if(m_pFilteringTable)
	{
		free(m_pFilteringTable);
		m_pFilteringTable = NULL;
	}
	return IPACM_SUCCESS;
}

#ifdef IPA_V6_UL_WL_FIREWALL_HANDLE

bool IPACM_Lan::replicate_flt_rule(ipa_flt_rule_add *replicate_rule,
		ipa_flt_rule_add *q6_rule,
		ipa_flt_rule_add *fw_rule)
{
	bool ret;
	/* Combine both Q6 UL and FW rule equations */
	memset(replicate_rule, 0, sizeof(ipa_flt_rule_add));
	memcpy(replicate_rule, fw_rule, sizeof(ipa_flt_rule_add));
	ret = m_filtering.combine_flt_attribute(replicate_rule, q6_rule);
	if (ret == false)
		goto exit;
	replicate_rule->rule.rt_tbl_idx = q6_rule->rule.rt_tbl_idx;
	replicate_rule->rule.hashable = q6_rule->rule.hashable;
	replicate_rule->rule.rule_id = q6_rule->rule.rule_id;
	replicate_rule->rule.rt_tbl_hdl = q6_rule->rule.rt_tbl_hdl;
	replicate_rule->rule.action = IPACM_Iface::ipacmcfg->IsIpv6CTEnabled()?
		IPA_PASS_TO_SRC_NAT : IPA_PASS_TO_ROUTING;
exit:
	return ret;
}

/*
 * Config and installing (UL + v6 ul wl firewall) rules on
 * AP lan rx table with replication effort.
 * 1. delete UL rules
 * 2. Have v6 Q6 UL rules
 * 3. Prepare rules with replicate effort
 * 4. Install the modified rules.
 * 5. Send the indices to Q6.
 * R --> Indicate the rule to be replicated
 * Eg. I/p ==> 1, 2(R), 3, 4(R), 5 || with 2 UL firewall rules
 *     O/p ==> 1, 2(1), 2(2), 3, 4(1), 4(2), 5
 * Send the indices of all rules to Q6.
 */

int IPACM_Lan::config_dft_firewall_rules_ul_ex(IPACM_firewall_conf_t* firewall_conf,
		struct ipa_flt_rule_add *rules, int vid)
{
	ipacm_ext_prop* ext_prop = NULL;
	int fd = 0, i = 0, j = 0, k = 0, eth_idx = 0;
	int ret = 0, len = 0, index = 0;
	struct ipa_fltr_installed_notif_req_msg_v01 flt_index;
	int q6_v6_ul_rules = 0, replicate_rules = 0;
	int v6_ul_wl_rules = 0, total_rules = 0;
	struct ipa_ioc_add_flt_rule *pFilteringTable = NULL;
	struct ipa_flt_rule_add flt_rule_entry, flt_rule_entry_r, flt_rule_entry_fw, temp_rule;
	struct ipa_ioc_generate_flt_eq flt_eq;
	uint8_t xlat_mux_id;
	struct ipa_ioc_add_flt_rule_v2 *pFilteringTable_v2 = NULL;
	struct ipa_flt_rule_add_v2 flt_rule_entry_v2;

	if (rx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "No rx properties registered for iface %s\n", dev_name);
		return IPACM_SUCCESS;
	}

	/* 1. Delete: Already expected to be taken care */
	/* 2: ext_prop will have a Q6 UL rules*/
	ext_prop = IPACM_Iface::ipacmcfg->GetExtProp(IPA_IP_v6);

	if(ext_prop == NULL || ext_prop->num_ext_props <= 0)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "No extended property.\n");
		return IPACM_SUCCESS;
	}

	fd = open(IPA_DEVICE_NAME, O_RDWR);
	if (0 == fd)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed opening %s.\n", IPA_DEVICE_NAME);
		return IPACM_FAILURE;
	}

	if (ext_prop->num_ext_props > MAX_WAN_UL_FILTER_RULES)
	{
		IPACM_LOG(IPACM_LOG_INFO, "number of modem UL rules > MAX_WAN_UL_FILTER_RULES, aborting...\n");
		close(fd);
		return IPACM_FAILURE;
	}

	/* 3: Prepare rules with replicate effort*/
	/*
	 * Calc total number of rules
	 * Eg:
	 * N --> Q6 # number of UL rules
	 * M --> Replicate # rule (M <= N)
	 * X --> v6 UL WL rule
	 * Total = ((M * X) + (N - M))
	 *
	 */
	/* Q6 # of v6 UL rules */
	q6_v6_ul_rules = ext_prop->num_ext_props;
	IPACM_LOG(IPACM_LOG_DEBUG, "q6_v6_ul_rules %d\n", q6_v6_ul_rules);

	/* Get replicate count */
	for (i = 0; i < q6_v6_ul_rules; i++)
		if (ext_prop->prop[i].replicate_needed == true)
			replicate_rules++;

	IPACM_LOG(IPACM_LOG_DEBUG, "replicate_rules %d\n", replicate_rules);

	/* Calc v6 UL WL rule*/
	for (i = 0; i < firewall_conf->num_extd_firewall_entries; i++)
	{
		if (firewall_conf->extd_firewall_entries[i].ip_vsn == 6 &&
				firewall_conf->extd_firewall_entries[i].firewall_direction
				== IPACM_MSGR_UL_FIREWALL
#ifdef FEATURE_IPV6_NAT
			&& !firewall_conf->extd_firewall_entries[i].IPV6NatEnabledfw
#endif
			)
		{
			v6_ul_wl_rules++;
			if (firewall_conf->extd_firewall_entries[i].attrib.u.v6.next_hdr ==
				IPACM_FIREWALL_IPPROTO_TCP_UDP)
			{
				v6_ul_wl_rules++; //rule should be installed for TCP and UDP both
			}
		}
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "v6_ul_wl_rules %d\n", v6_ul_wl_rules);

	if ((v6_ul_wl_rules == 0) || (replicate_rules == 0))
	{
		/*
		 * There is no rule to WL
		 * Dont install any UL rules
		 * Take all in exception path
		 * Will be dropped in linux kernel
		 */
		modem_ul_v6_set[0] = true;
		ret = IPACM_SUCCESS;
		goto close_fd;
	}

	total_rules = ((replicate_rules * v6_ul_wl_rules) +
			(q6_v6_ul_rules - replicate_rules));
	IPACM_LOG(IPACM_LOG_INFO, "total_rules %d\n", total_rules);

	/* ***** */

	memset(&flt_index, 0, sizeof(flt_index));
	flt_index.source_pipe_index = ioctl(fd, IPA_IOC_QUERY_EP_MAPPING, rx_prop->rx[0].src_pipe);
#ifdef FEATURE_IPACM_PER_CLIENT_STATS
	if (tx_prop && IPACM_Iface::ipacmcfg->ipacm_lan_stats_enable)
	{
		flt_index.dst_pipe_id_valid = 1;
		flt_index.dst_pipe_id_len = tx_prop->num_tx_props;
		for (i = 0; i < tx_prop->num_tx_props && i < QMI_IPA_MAX_CLIENT_DST_PIPES; i++)
		{
			flt_index.dst_pipe_id[i] = ioctl(fd, IPA_IOC_QUERY_EP_MAPPING, tx_prop->tx[i].dst_pipe);
		}
	}
#endif
	flt_index.install_status = IPA_QMI_RESULT_SUCCESS_V01;
	flt_index.rule_id_ex_valid = 1;
	flt_index.rule_id_ex_len = total_rules - 1;

	flt_index.embedded_pipe_index_valid = 1;
	flt_index.embedded_pipe_index = ioctl(fd, IPA_IOC_QUERY_EP_MAPPING, IPA_CLIENT_APPS_LAN_WAN_PROD);
	flt_index.retain_header_valid = 1;
	flt_index.retain_header = 0;
	flt_index.embedded_call_mux_id_valid = 1;
	flt_index.embedded_call_mux_id = IPACM_Iface::ipacmcfg->GetQmapId();

	len = sizeof(struct ipa_ioc_add_flt_rule) + total_rules * sizeof(struct ipa_flt_rule_add);
	pFilteringTable = (struct ipa_ioc_add_flt_rule*)malloc(len);
	if (pFilteringTable == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Error Locate ipa_flt_rule_add memory...\n");
		close(fd);
		return IPACM_FAILURE;
	}
	memset(pFilteringTable, 0, len);

	pFilteringTable->commit = 1;
	pFilteringTable->ep = rx_prop->rx[0].src_pipe;
	pFilteringTable->global = false;
	pFilteringTable->ip = IPA_IP_v6;
	pFilteringTable->num_rules = total_rules;

	memset(&flt_rule_entry, 0, sizeof(struct ipa_flt_rule_add));
	flt_rule_entry.at_rear = true;
	flt_rule_entry.flt_rule_hdl = -1;
	flt_rule_entry.status = -1;
	flt_rule_entry.rule.retain_hdr = 0;
	flt_rule_entry.rule.to_uc = 0;
	flt_rule_entry.rule.eq_attrib_type = 1;

	index = IPACM_Iface::ipacmcfg->getFltRuleCount(rx_prop->rx[0].src_pipe, IPA_IP_v6);

	/* Traverse all q6_v6_ul_rules */
	for (i = 0; i < q6_v6_ul_rules; i++)
	{
		memcpy(&flt_rule_entry.rule.eq_attrib,
				&ext_prop->prop[i].eq_attrib,
				sizeof(ext_prop->prop[i].eq_attrib));
		flt_rule_entry.rule.rt_tbl_idx = ext_prop->prop[i].rt_tbl_idx;
		flt_rule_entry.rule.hashable = ext_prop->prop[i].is_rule_hashable;
		flt_rule_entry.rule.rule_id = ext_prop->prop[i].rule_id;

		if(rx_prop->rx[0].attrib.attrib_mask & IPA_FLT_META_DATA) //turn on meta-data equation
		{
			flt_rule_entry.rule.eq_attrib.rule_eq_bitmap |= (1<<9);
			flt_rule_entry.rule.eq_attrib.metadata_meq32_present = 1;
			flt_rule_entry.rule.eq_attrib.metadata_meq32.offset = 0;
			flt_rule_entry.rule.eq_attrib.metadata_meq32.value |= rx_prop->rx[0].attrib.meta_data;
			flt_rule_entry.rule.eq_attrib.metadata_meq32.mask |= rx_prop->rx[0].attrib.meta_data_mask;
		}
		/* Is this rule needed replication w.r.t v6 UL WL rule ?*/
		if (ext_prop->prop[i].replicate_needed == true)
		{
			/* Replicate logic */
			for (j = 0; j < firewall_conf->num_extd_firewall_entries; j++)
			{
				if (firewall_conf->extd_firewall_entries[j].ip_vsn == 6 &&
						firewall_conf->extd_firewall_entries[j].firewall_direction
						== IPACM_MSGR_UL_FIREWALL)
				{
#ifdef FEATURE_IPV6_NAT
					// in ipv6_nat_enable=false case, ignore the firewall rules if it's specific to v6nat
					if(firewall_conf->extd_firewall_entries[j].IPV6NatEnabledfw)
						continue;
#endif
					// if sw-allowed then do not add rule here
					if(firewall_conf->extd_firewall_entries[j].SWAllowed_ex)
						continue;

					memset(&flt_rule_entry_fw, 0, sizeof(struct ipa_flt_rule_add));
					flt_rule_entry_fw.at_rear = 1;
					flt_rule_entry_fw.flt_rule_hdl = -1;
					flt_rule_entry_fw.status = -1;
					flt_rule_entry_fw.rule.hashable = true;
					flt_rule_entry_fw.rule.eq_attrib_type = 1;

					flt_rule_entry.rule.rt_tbl_hdl =
						IPACM_Iface::ipacmcfg->rt_tbl_wan_v6.hdl;

					memcpy(&flt_rule_entry_fw.rule.attrib,
							&firewall_conf->extd_firewall_entries[j].attrib,
							sizeof(struct ipa_rule_attrib));

					flt_rule_entry_fw.rule.attrib.attrib_mask |= rx_prop->rx[0].attrib.attrib_mask;
					flt_rule_entry_fw.rule.attrib.attrib_mask &= ~IPA_FLT_META_DATA;
					flt_rule_entry_fw.rule.attrib.meta_data_mask = rx_prop->rx[0].attrib.meta_data_mask;
					flt_rule_entry_fw.rule.attrib.meta_data = rx_prop->rx[0].attrib.meta_data;

					memcpy(&temp_rule.rule.attrib,
							&flt_rule_entry_fw.rule.attrib,
							sizeof(struct ipa_rule_attrib));

					flt_rule_entry_fw.rule.attrib.u.v6.src_addr[3] =
						temp_rule.rule.attrib.u.v6.src_addr[0];
					flt_rule_entry_fw.rule.attrib.u.v6.src_addr[2] =
						temp_rule.rule.attrib.u.v6.src_addr[1];
					flt_rule_entry_fw.rule.attrib.u.v6.src_addr[1] =
						temp_rule.rule.attrib.u.v6.src_addr[2];
					flt_rule_entry_fw.rule.attrib.u.v6.src_addr[0] =
						temp_rule.rule.attrib.u.v6.src_addr[3];

					flt_rule_entry_fw.rule.attrib.u.v6.src_addr_mask[3] =
						temp_rule.rule.attrib.u.v6.src_addr_mask[0];
					flt_rule_entry_fw.rule.attrib.u.v6.src_addr_mask[2] =
						temp_rule.rule.attrib.u.v6.src_addr_mask[1];
					flt_rule_entry_fw.rule.attrib.u.v6.src_addr_mask[1] =
						temp_rule.rule.attrib.u.v6.src_addr_mask[2];
					flt_rule_entry_fw.rule.attrib.u.v6.src_addr_mask[0] =
						temp_rule.rule.attrib.u.v6.src_addr_mask[3];

					flt_rule_entry_fw.rule.attrib.u.v6.dst_addr[3] =
						temp_rule.rule.attrib.u.v6.dst_addr[0];
					flt_rule_entry_fw.rule.attrib.u.v6.dst_addr[2] =
						temp_rule.rule.attrib.u.v6.dst_addr[1];
					flt_rule_entry_fw.rule.attrib.u.v6.dst_addr[1] =
						temp_rule.rule.attrib.u.v6.dst_addr[2];
					flt_rule_entry_fw.rule.attrib.u.v6.dst_addr[0] =
						temp_rule.rule.attrib.u.v6.dst_addr[3];

					flt_rule_entry_fw.rule.attrib.u.v6.dst_addr_mask[3] =
						temp_rule.rule.attrib.u.v6.dst_addr_mask[0];
					flt_rule_entry_fw.rule.attrib.u.v6.dst_addr_mask[2] =
						temp_rule.rule.attrib.u.v6.dst_addr_mask[1];
					flt_rule_entry_fw.rule.attrib.u.v6.dst_addr_mask[1] =
						temp_rule.rule.attrib.u.v6.dst_addr_mask[2];
					flt_rule_entry_fw.rule.attrib.u.v6.dst_addr_mask[0] =
						temp_rule.rule.attrib.u.v6.dst_addr_mask[3];

					/* check if the rule is define as TCP/UDP */
					if (firewall_conf->extd_firewall_entries[j].attrib.u.v6.next_hdr == IPACM_FIREWALL_IPPROTO_TCP_UDP)
					{
						/* insert TCP rule*/
						flt_rule_entry_fw.rule.attrib.u.v6.next_hdr = IPACM_FIREWALL_IPPROTO_TCP;

						/* Actual replication happens here*/
						if (replicate_flt_rule(&flt_rule_entry_r, &flt_rule_entry, &flt_rule_entry_fw) == false)
							continue;
						memcpy(&pFilteringTable->rules[k], &flt_rule_entry_r, sizeof(flt_rule_entry));
						IPACM_LOG(IPACM_LOG_DEBUG, "Modem UL filtering rule %d has index %d\n", i, index);
						/* Rule ID of replicate is same as Q6 rule I.D still */
						flt_index.rule_id_ex[k] = ext_prop->prop[i].rule_id;
						index++; k++;

						/* insert UDP rule*/
						flt_rule_entry_fw.rule.attrib.u.v6.next_hdr = IPACM_FIREWALL_IPPROTO_UDP;

						/* Actual replication happens here*/
						if (replicate_flt_rule(&flt_rule_entry_r, &flt_rule_entry, &flt_rule_entry_fw) == false)
							continue;
						memcpy(&pFilteringTable->rules[k], &flt_rule_entry_r, sizeof(flt_rule_entry));
						IPACM_LOG(IPACM_LOG_DEBUG, "Modem UL filtering rule %d has index %d\n", i, index);
						/* Rule ID of replicate is same as Q6 rule I.D still */
						flt_index.rule_id_ex[k] = ext_prop->prop[i].rule_id;
						index++; k++;
					}
					else
					{
						/* Actual replication happens here*/
						if (replicate_flt_rule(&flt_rule_entry_r, &flt_rule_entry, &flt_rule_entry_fw) == false)
							continue;
						IPACM_LOG(IPACM_LOG_DEBUG, "Modem UL filtering rule %d has index %d\n", i, index);
						memcpy(&pFilteringTable->rules[k], &flt_rule_entry_r, sizeof(flt_rule_entry));
						/* Rule ID of replicate is same as Q6 rule I.D still */
						flt_index.rule_id_ex[k] = ext_prop->prop[i].rule_id;
						index++; k++;
					}
				} /* if loop -->WL rule is there */
			} /* for loop */
		}
		else
		{	/* No? just install as it is */
			flt_rule_entry.rule.action = IPACM_Iface::ipacmcfg->IsIpv6CTEnabled()?
				IPA_PASS_TO_SRC_NAT : IPA_PASS_TO_ROUTING;
			memcpy(&pFilteringTable->rules[k], &flt_rule_entry, sizeof(flt_rule_entry));
			IPACM_LOG(IPACM_LOG_DEBUG, "Modem UL filtering rule %d has index %d\n", i, index);
			flt_index.rule_id_ex[k] = ext_prop->prop[i].rule_id;
			index++; k++;
		}
	}

	if(false == m_filtering.SendFilteringRuleIndex(&flt_index))
	{
		IPACM_LOG(IPACM_LOG_ERR, "Error sending filtering rule index, aborting...\n");
		ret = IPACM_FAILURE;
		goto alloc_fail;
	}

#ifdef FEATURE_IPACM_PER_CLIENT_STATS
	if (IPACM_Iface::ipacmcfg->ipacm_lan_stats_enable == false)
#endif
	{
		if(false == m_filtering.AddFilteringRule(pFilteringTable))
		{
			IPACM_LOG(IPACM_LOG_ERR, "Error Adding RuleTable to Filtering, aborting...\n");
			ret = IPACM_FAILURE;
			goto alloc_fail;
		}
		else
		{
			for(i = 0; i < pFilteringTable->num_rules; i++)
			{
				wan_ul_fl_rule_hdl_v6[0][num_wan_ul_fl_rule_v6[0]] = pFilteringTable->rules[i].flt_rule_hdl;
				num_wan_ul_fl_rule_v6[0]++;
			}
			IPACM_Iface::ipacmcfg->increaseFltRuleCount(rx_prop->rx[0].src_pipe, IPA_IP_v6,
					pFilteringTable->num_rules);
		}
	}
#ifdef FEATURE_IPACM_PER_CLIENT_STATS
	else
	{
#if defined(FEATURE_IPACM_PER_CLIENT_STATS) && defined(IPA_HW_FNR_STATS)
		/* Install v6 ul firewall rules per client*/
		/************************/
#if 0
		/* Catch-all rule*/
		len = sizeof(struct ipa_ioc_add_flt_rule_v2);

		pFilteringTable_v2 = (struct ipa_ioc_add_flt_rule_v2*)malloc(len);
		if (pFilteringTable_v2 == NULL)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Error ipa_ioc_add_flt_rule_v2 memory...\n");
			ret = IPACM_FAILURE;
			goto alloc_fail;
		}
		memset(pFilteringTable_v2, 0, len);

		pFilteringTable_v2->rules = (uintptr_t)calloc(1, sizeof(struct ipa_flt_rule_add_v2));
		if (!pFilteringTable->rules) {
			IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate memory for filtering rules\n");
			ret = IPACM_FAILURE;
			free(pFilteringTable_v2);
			goto alloc_fail; //Todo: Free pFilteringTable_v2 memory
		}

		pFilteringTable_v2->commit = 1;
		pFilteringTable_v2->ep = rx_prop->rx[0].src_pipe;
		pFilteringTable_v2->global = false;
		pFilteringTable_v2->ip = IPA_IP_v6;
		pFilteringTable_v2->num_rules = 1;
		pFilteringTable_v2->flt_rule_size = sizeof(struct ipa_flt_rule_add_v2);

		memset(&flt_rule_entry_v2, 0, sizeof(struct ipa_flt_rule_add_v2)); // Zero All Fields
		flt_rule_entry_v2.at_rear = true;
		flt_rule_entry_v2.flt_rule_hdl = -1;
		flt_rule_entry_v2.status = -1;
		flt_rule_entry_v2.rule.retain_hdr = 1;

		flt_rule_entry_v2.rule.action = IPA_PASS_TO_EXCEPTION;
		memcpy((void *)pFilteringTable_v2->rules, &flt_rule_entry_v2, sizeof(flt_rule_entry_v2));

		if(false == m_filtering.addRules(pFilteringTable_v2))
		{
			IPACM_LOG(IPACM_LOG_ERR, "Error Adding RuleTable to Filtering, aborting...\n");
			free((void *)pFilteringTable_v2->rules);
			free(pFilteringTable_v2);
			ret = IPACM_FAILURE;
			goto alloc_fail;
		}
		else
		{
				wan_ul_fl_rule_hdl_v6[num_wan_ul_fl_rule_v6] =
					((struct ipa_flt_rule_add_v2 *)pFilteringTable_v2->rules)[i].flt_rule_hdl;
				num_wan_ul_fl_rule_v6++;
				IPACM_Iface::ipacmcfg->increaseFltRuleCount(rx_prop->rx[0].src_pipe, IPA_IP_v6, 1);
		}
#endif
		/*All rules installation */
		num_wan_ul_fl_rule_v6[0] = pFilteringTable->num_rules;
		for (eth_idx = 0; eth_idx < num_eth_client; eth_idx++)
		{
			install_uplink_filter_rule_per_client_v2(ext_prop, IPA_IP_v6, IPACM_Wan::getXlat_Mux_Id(),
				get_client_memptr(eth_client, eth_idx)->mac,
				get_client_memptr(eth_client, eth_idx)->ul_cnt_idx,
				pFilteringTable, true);
		}
	/************************/
#else
		num_wan_ul_fl_rule_v6[0] = pFilteringTable->num_rules;
#endif
	}
#endif

	modem_ul_v6_set[0] = true;

alloc_fail:
	free(pFilteringTable);
close_fd:
	close(fd);
	return ret;
}

#else //IPA_V6_UL_WL_FIREWALL_HANDLE

/* Configure UL firewall rules, to be sent to Q6 side*/
int IPACM_Lan::config_dft_firewall_rules_ul_ex(IPACM_firewall_conf_t* firewall_conf,
	struct ipa_flt_rule_add *rules, int vid)
{
	struct ipa_flt_rule_add flt_rule_entry;
	ipa_ioc_get_rt_tbl_indx rt_tbl_idx;
	ipa_ioc_generate_flt_eq flt_eq;
	int i, len = 0, rule_v6_ul = 0;
	int orig_num_q6_rules = 0;

	if (rx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "No rx properties registered for iface %s\n", dev_name);
		return IPACM_SUCCESS;
	}

	if(IPACM_Wan::get_pdn_num_fw_rules_by_vid(vid, &orig_num_q6_rules))
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed getting num of Q6 rules for VID %d\n", vid);
		return IPACM_FAILURE;
	}

	for (i = 0; i < firewall_conf->num_extd_firewall_entries; i++)
	{
		if (firewall_conf->extd_firewall_entries[i].ip_vsn == 6 &&
			firewall_conf->extd_firewall_entries[i].firewall_direction
			== IPACM_MSGR_UL_FIREWALL)
		{
#ifdef FEATURE_IPV6_NAT
			// in ipv6_nat_enable=false case, ignore the firewall rules if it's specific to v6nat
			if(firewall_conf->extd_firewall_entries[i].IPV6NatEnabledfw)
				continue;
#endif
			memset(&flt_rule_entry, 0, sizeof(struct ipa_flt_rule_add));
			flt_rule_entry.at_rear = true;
			flt_rule_entry.flt_rule_hdl = -1;
			flt_rule_entry.status = -1;
			flt_rule_entry.rule.retain_hdr = 1;
			flt_rule_entry.rule.to_uc = 0;
			flt_rule_entry.rule.eq_attrib_type = 1;
			flt_rule_entry.rule.action = IPA_PASS_TO_ROUTING;

			flt_rule_entry.rule.hashable = true;

			memset(&rt_tbl_idx, 0, sizeof(rt_tbl_idx));
			rt_tbl_idx.ip = IPA_IP_v6;
			/* matched rules for v6 go PASS_TO_ROUTE */
			if(firewall_conf->rule_action_accept == true)
			{
				strlcpy(rt_tbl_idx.name, IPACM_Iface::ipacmcfg->rt_tbl_wan_v6.name, IPA_RESOURCE_NAME_MAX);
			}
			else
			{
				strlcpy(rt_tbl_idx.name, IPACM_Iface::ipacmcfg->rt_tbl_wan_dl.name, IPA_RESOURCE_NAME_MAX);
			}
			rt_tbl_idx.name[IPA_RESOURCE_NAME_MAX-1] = '\0';
			if(0 != ioctl(IPACM_Wan::m_fd_ipa_ul, IPA_IOC_QUERY_RT_TBL_INDEX, &rt_tbl_idx))
			{
				IPACM_LOG(IPACM_LOG_ERR, "Failed to get routing table index from name\n");
				return IPACM_FAILURE;
			}
			flt_rule_entry.rule.rt_tbl_idx = rt_tbl_idx.idx;
			IPACM_LOG(IPACM_LOG_DEBUG, "Routing table %s has index %d\n", rt_tbl_idx.name, rt_tbl_idx.idx);

			memcpy(&flt_rule_entry.rule.attrib,
			&firewall_conf->extd_firewall_entries[i].attrib,
			sizeof(struct ipa_rule_attrib));
			flt_rule_entry.rule.attrib.attrib_mask |= rx_prop->rx[0].attrib.attrib_mask;
			flt_rule_entry.rule.attrib.attrib_mask &= ~IPA_FLT_META_DATA;
			flt_rule_entry.rule.attrib.meta_data_mask = rx_prop->rx[0].attrib.meta_data_mask;
			flt_rule_entry.rule.attrib.meta_data = rx_prop->rx[0].attrib.meta_data;
			change_to_network_order(IPA_IP_v6, &flt_rule_entry.rule.attrib);

			/* check if the rule is define as TCP/UDP */
			if (firewall_conf->extd_firewall_entries[i].attrib.u.v6.next_hdr == IPACM_FIREWALL_IPPROTO_TCP_UDP)
			{
				/* insert TCP rule*/
				flt_rule_entry.rule.attrib.u.v6.next_hdr = IPACM_FIREWALL_IPPROTO_TCP;
				memset(&flt_eq, 0, sizeof(flt_eq));
				memcpy(&flt_eq.attrib, &flt_rule_entry.rule.attrib, sizeof(flt_eq.attrib));
				flt_eq.ip = IPA_IP_v6;
				if(0 != ioctl(IPACM_Wan::m_fd_ipa_ul, IPA_IOC_GENERATE_FLT_EQ, &flt_eq))
				{
					IPACM_LOG(IPACM_LOG_ERR, "Failed to get eq_attrib\n");
					return IPACM_FAILURE;
				}

				memcpy(&flt_rule_entry.rule.eq_attrib,
					&flt_eq.eq_attrib,
					sizeof(flt_rule_entry.rule.eq_attrib));
				memcpy(&(rules[rule_v6_ul]), &flt_rule_entry, sizeof(struct ipa_flt_rule_add));
				rule_v6_ul++;

				/* insert UDP rule*/
				flt_rule_entry.rule.attrib.u.v6.next_hdr = IPACM_FIREWALL_IPPROTO_UDP;
				memset(&flt_eq, 0, sizeof(flt_eq));
				memcpy(&flt_eq.attrib, &flt_rule_entry.rule.attrib, sizeof(flt_eq.attrib));
				flt_eq.ip = IPA_IP_v6;
				if(0 != ioctl(IPACM_Wan::m_fd_ipa_ul, IPA_IOC_GENERATE_FLT_EQ, &flt_eq))
				{
					IPACM_LOG(IPACM_LOG_ERR, "Failed to get eq_attrib\n");
					return IPACM_FAILURE;
				}

				memcpy(&flt_rule_entry.rule.eq_attrib,
					&flt_eq.eq_attrib,
					sizeof(flt_rule_entry.rule.eq_attrib));
				memcpy(&(rules[rule_v6_ul]), &flt_rule_entry, sizeof(struct ipa_flt_rule_add));
				rule_v6_ul++;
			}
			else
			{
				memset(&flt_eq, 0, sizeof(flt_eq));
				memcpy(&flt_eq.attrib, &flt_rule_entry.rule.attrib, sizeof(flt_eq.attrib));
				flt_eq.ip = IPA_IP_v6;
				if(0 != ioctl(IPACM_Wan::m_fd_ipa_ul, IPA_IOC_GENERATE_FLT_EQ, &flt_eq))
				{
					IPACM_LOG(IPACM_LOG_ERR, "Failed to get eq_attrib\n");
					return IPACM_FAILURE;
				}

				memcpy(&flt_rule_entry.rule.eq_attrib,
					&flt_eq.eq_attrib,
					sizeof(flt_rule_entry.rule.eq_attrib));
				memcpy(&(rules[rule_v6_ul]), &flt_rule_entry, sizeof(struct ipa_flt_rule_add));
				rule_v6_ul++;
			}
		}
	} /* end of firewall ipv6 filter rule add for loop*/

	if(IPACM_Wan::num_firewall_v6_ul - orig_num_q6_rules + rule_v6_ul > IPACM_MAX_FIREWALL_ENTRIES)
	{
		IPACM_LOG(IPACM_LOG_ERR, "exceeded overall number of possible Q6 firewall rules for all PDNs, aborting\n");
		return IPACM_FAILURE;
	}

	if(IPACM_Lan::install_wan_firewall_rule_ul(true, vid, rule_v6_ul))
	{
		IPACM_LOG(IPACM_LOG_ERR, "failed sending QMI to Q6\n");
		return IPACM_FAILURE;
	}

	if(IPACM_Wan::set_pdn_num_fw_rules_by_vid(vid, rule_v6_ul))
	{
		IPACM_LOG(IPACM_LOG_ERR, "failed setting num of Q6 rules for VID %d\n", vid);
	}
	IPACM_LOG(IPACM_LOG_INFO, "total %d Q6 UL firewall rules sent to Q6, %d just sent for vid %d\n \n",
		IPACM_Wan::num_firewall_v6_ul,
		rule_v6_ul,
		vid);
	return IPACM_SUCCESS;
}
#endif //IPA_V6_UL_WL_FIREWALL_HANDLE
/* delete UL firewall rules, to be sent to Q6 side*/
int IPACM_Lan::disable_dft_firewall_rules_ul_ex(int vid)
{
	int ret;
	ipacm_event_vlan_pdn data;

	if(IPACM_Iface::ipacmcfg->ipv6_nat_enable)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "IPv6 NAT is enable. No change needed for firewall rule\n");
		return IPACM_SUCCESS;
	}
#ifndef IPA_V6_UL_WL_FIREWALL_HANDLE
	if(IPACM_Lan::install_wan_firewall_rule_ul(false, vid, 0))
	{
		IPACM_LOG(IPACM_LOG_ERR, "failed sending QMI to Q6\n");
		return IPACM_FAILURE;
	}
#else //IPA_V6_UL_WL_FIREWALL_HANDLE
#ifdef FEATURE_VLAN_MPDN
	/* Install the deleted UL rules back, since the firewall is disabled */
	if((IPACM_Iface::ipacmcfg->iface_in_vlan_mode(dev_name)) &&
				(IPACM_Iface::ipacmcfg->ipacm_mpdn_enable == true))
	{
		if(is_any_mux_up(IPA_IP_v6))
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "firewall disabled & VLAN PDN up, restore modem ul rules (v6)\n");
			for(int i = 0; i < IPA_MAX_NUM_HW_PDNS; i++)
			{
				data.iptype = IPA_IP_v6;
				data.VlanID = vid;
				if(v6_mux_up[i].mux_id)
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "mux %d up, restore v6 VLAN PDN rules\n", v6_mux_up[i].mux_id);
					data.mux_id = v6_mux_up[i].mux_id;
					handle_vlan_pdn_up(&data, false);
				}
			}
		}
	}
	else if (IPACM_Wan::isWanUP_V6(ipa_if_num)) {
		if(!handle_uplink_filter_rule(IPACM_Iface::ipacmcfg->GetExtProp(IPA_IP_v6),
			IPA_IP_v6, IPACM_Iface::ipacmcfg->GetQmapId(), false, true))
			modem_ul_v6_set[0] = true;
#else
	if (IPACM_Wan::isWanUP_V6(ipa_if_num)) {
		if(!handle_uplink_filter_rule(IPACM_Iface::ipacmcfg->GetExtProp(IPA_IP_v6),
			IPA_IP_v6, IPACM_Iface::ipacmcfg->GetQmapId()))
			modem_ul_v6_set[0] = true;
#endif //FEATURE_VLAN_MPDN
#if defined FEATURE_IPACM_PER_CLIENT_STATS && defined IPA_HW_FNR_STATS
		/* Install Q6 UL rules for all the clients. */
		if (IPACM_Iface::ipacmcfg->ipacm_lan_stats_enable == true)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Install original per client V6 UL filter rules \n");
			ret = install_uplink_filter_rule(IPACM_Iface::ipacmcfg->GetExtProp(IPA_IP_v6), IPA_IP_v6, IPACM_Iface::ipacmcfg->GetQmapId());
			if (ret == IPACM_FAILURE)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, " failed to install per client rules for V6 UL\n");
				return ret;
			}
		}
#endif //FEATURE_IPACM_PER_CLIENT_STATS && IPA_HW_FNR_STATS
	}
#endif //IPA_V6_UL_WL_FIREWALL_HANDLE

	if(IPACM_Wan::set_pdn_num_fw_rules_by_vid(vid, 0))
	{
		IPACM_LOG(IPACM_LOG_ERR, "failed setting num of Q6 rules for VID %d\n", vid);
		return IPACM_FAILURE;
	}
	return IPACM_SUCCESS;
}

/* Configure and install UL firewall rules, to be installed on client side */
int IPACM_Lan::config_dft_firewall_rules_ul(IPACM_firewall_conf_t* firewall_conf,
				ul_firewall_t *ul_firewall, int vid)
{
	struct ipa_flt_rule_add flt_rule_entry;
	int len = 0, i;
	int res = IPACM_SUCCESS;

	if (rx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "No rx properties registered for iface %s\n", dev_name);
		return IPACM_SUCCESS;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "num rules %d, pdn dev_name %s, accept %d\n",
		firewall_conf->num_extd_firewall_entries,
		firewall_conf->net_dev,
		firewall_conf->rule_action_accept);

#ifdef FEATURE_VLAN_MPDN
	uint32_t v6_prefix[2];
	if(IPACM_Wan::GetV6PrefixByVid(vid, v6_prefix))
	{
		IPACM_LOG(IPACM_LOG_ERR, "couldn't get v6 prefix for vid %d\n", vid);
		return IPACM_FAILURE;
	}
#endif

	/* construct ipa_ioc_add_flt_rule with N firewall rules */
	ipa_ioc_add_flt_rule *m_pFilteringTable = NULL;
	len = sizeof(struct ipa_ioc_add_flt_rule) + 1 * sizeof(struct ipa_flt_rule_add);
	m_pFilteringTable = (struct ipa_ioc_add_flt_rule *)calloc(1, len);

	if (!m_pFilteringTable)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Error Locate ipa_flt_rule_add memory...\n");
		return IPACM_FAILURE;
	}

	if (false == m_routing.GetRoutingTable(&IPACM_Iface::ipacmcfg->rt_tbl_wan_v6))
	{
		IPACM_LOG(IPACM_LOG_ERR, "m_routing.GetRoutingTable(rt_tbl_wan_v6) Failed.\n");
		res = IPACM_FAILURE;
		goto fail;
	}

	if(ul_firewall->num_ul_firewall_installed >= IPACM_MAX_FIREWALL_ENTRIES)
	{
		IPACM_LOG(IPACM_LOG_ERR, "reached MAX num of UL FW rules for ep, skipping pdn firewall (vid %d)\n", vid);
		res = IPACM_FAILURE;
		goto fail;
	}

	/* Catch-all filter rule in case of whitelisting case, redirecting packets to exception path */
	if (firewall_conf->rule_action_accept == true)
	{
		memset(m_pFilteringTable, 0, len);
		m_pFilteringTable->commit = 1;

		m_pFilteringTable->ep = rx_prop->rx[0].src_pipe;
		m_pFilteringTable->global = false;
		m_pFilteringTable->ip = IPA_IP_v6;
		m_pFilteringTable->num_rules = (uint8_t)1;

		IPACM_LOG(IPACM_LOG_DEBUG, "Catch all rule to drop all in excep path\n");

		memset(&flt_rule_entry, 0, sizeof(struct ipa_flt_rule_add));
	   	flt_rule_entry.at_rear = false;
		flt_rule_entry.flt_rule_hdl = -1;
		flt_rule_entry.status = -1;
		flt_rule_entry.rule.action = IPA_PASS_TO_EXCEPTION;
		flt_rule_entry.rule.hashable = true;
#ifdef FEATURE_VLAN_MPDN
		flt_rule_entry.rule.attrib.attrib_mask |= IPA_FLT_SRC_ADDR;
		flt_rule_entry.rule.attrib.u.v6.src_addr[0] = v6_prefix[0];
		flt_rule_entry.rule.attrib.u.v6.src_addr[1] = v6_prefix[1];
		flt_rule_entry.rule.attrib.u.v6.src_addr[2] = 0x0;
		flt_rule_entry.rule.attrib.u.v6.src_addr[3] = 0x0;
		flt_rule_entry.rule.attrib.u.v6.src_addr_mask[0] = 0xFFFFFFFF;
		flt_rule_entry.rule.attrib.u.v6.src_addr_mask[1] = 0xFFFFFFFF;
		flt_rule_entry.rule.attrib.u.v6.src_addr_mask[2] = 0x0;
		flt_rule_entry.rule.attrib.u.v6.src_addr_mask[3] = 0x0;
#endif
		memcpy(&(m_pFilteringTable->rules[0]), &flt_rule_entry, sizeof(struct ipa_flt_rule_add));

		if (false == m_filtering.AddFilteringRule(m_pFilteringTable))
		{
			IPACM_LOG(IPACM_LOG_ERR, "Error Adding Filtering rules, aborting...\n");
			res = IPACM_FAILURE;
			goto fail;
		}
		else
		{
			IPACM_Iface::ipacmcfg->increaseFltRuleCount(m_pFilteringTable->ep, IPA_IP_v6, 1);
			/* save v6 firewall filter rule handler */
			IPACM_LOG(IPACM_LOG_INFO, "flt rule hdl0=0x%x, status=0x%x\n", m_pFilteringTable->rules[0].flt_rule_hdl, m_pFilteringTable->rules[0].status);
		}

		ul_firewall->ul_firewall_handle[ul_firewall->num_ul_firewall_installed++] = m_pFilteringTable->rules[0].flt_rule_hdl;
	}

	memset(m_pFilteringTable, 0, len);
	m_pFilteringTable->commit = 1;
	m_pFilteringTable->ep = rx_prop->rx[0].src_pipe;
	m_pFilteringTable->global = false;
	m_pFilteringTable->ip = IPA_IP_v6;
	m_pFilteringTable->num_rules = (uint8_t)1;

	for (i = 0; i < firewall_conf->num_extd_firewall_entries; i++)
	{
		if(ul_firewall->num_ul_firewall_installed >= (IPACM_MAX_FIREWALL_ENTRIES - 1))
		{
			IPACM_LOG(IPACM_LOG_INFO, "reached MAX num of UL FW rules for ep, breaking\n");
			break;
		}
		if (firewall_conf->extd_firewall_entries[i].ip_vsn == 6 &&
			firewall_conf->extd_firewall_entries[i].firewall_direction ==
			IPACM_MSGR_UL_FIREWALL)
		{

#ifdef FEATURE_IPV6_NAT
			// in ipv6_nat_enable=false case, ignore the firewall rules if it's specific to v6nat
			if(firewall_conf->extd_firewall_entries[i].IPV6NatEnabledfw)
				continue;
#endif
			// if sw-allowed then do not add rules here
			if(firewall_conf->extd_firewall_entries[i].SWAllowed_ex)
				continue;

			memset(&flt_rule_entry, 0, sizeof(struct ipa_flt_rule_add));
			flt_rule_entry.at_rear = false;
			flt_rule_entry.flt_rule_hdl = -1;
			flt_rule_entry.status = -1;

			if(firewall_conf->rule_action_accept == true)
			{
				flt_rule_entry.rule.action =
					IPACM_Iface::ipacmcfg->IsIpv6CTEnabled() ? IPA_PASS_TO_SRC_NAT : IPA_PASS_TO_ROUTING;
			}
			else
			{
				flt_rule_entry.rule.action = IPA_PASS_TO_EXCEPTION;
			}

			flt_rule_entry.rule.hashable = true;

			flt_rule_entry.rule.rt_tbl_hdl = IPACM_Iface::ipacmcfg->rt_tbl_v6.hdl;
			memcpy(&flt_rule_entry.rule.attrib,
			&firewall_conf->extd_firewall_entries[i].attrib,
			sizeof(struct ipa_rule_attrib));

			flt_rule_entry.rule.attrib.attrib_mask |= rx_prop->rx[0].attrib.attrib_mask;
			flt_rule_entry.rule.attrib.meta_data_mask = rx_prop->rx[0].attrib.meta_data_mask;
			flt_rule_entry.rule.attrib.meta_data = rx_prop->rx[0].attrib.meta_data;
#ifdef FEATURE_VLAN_MPDN
			flt_rule_entry.rule.attrib.attrib_mask |= IPA_FLT_SRC_ADDR;
			flt_rule_entry.rule.attrib.u.v6.src_addr[0] = v6_prefix[0];
			flt_rule_entry.rule.attrib.u.v6.src_addr[1] = v6_prefix[1];
			flt_rule_entry.rule.attrib.u.v6.src_addr[2] = 0x0;
			flt_rule_entry.rule.attrib.u.v6.src_addr[3] = 0x0;
			flt_rule_entry.rule.attrib.u.v6.src_addr_mask[0] = 0xFFFFFFFF;
			flt_rule_entry.rule.attrib.u.v6.src_addr_mask[1] = 0xFFFFFFFF;
			flt_rule_entry.rule.attrib.u.v6.src_addr_mask[2] = 0x0;
			flt_rule_entry.rule.attrib.u.v6.src_addr_mask[3] = 0x0;
#endif

			/* check if the rule is define as TCP/UDP */
			if (firewall_conf->extd_firewall_entries[i].attrib.u.v6.next_hdr == IPACM_FIREWALL_IPPROTO_TCP_UDP)
			{
				/* insert TCP rule*/
				flt_rule_entry.rule.attrib.u.v6.next_hdr = IPACM_FIREWALL_IPPROTO_TCP;
				memcpy(&(m_pFilteringTable->rules[0]), &flt_rule_entry, sizeof(struct ipa_flt_rule_add));
				if (false == m_filtering.AddFilteringRule(m_pFilteringTable))
				{
					IPACM_LOG(IPACM_LOG_ERR, "Error Adding Filtering rules, aborting...\n");
					res = IPACM_FAILURE;
					goto fail;
				}
				else
				{
					IPACM_Iface::ipacmcfg->increaseFltRuleCount(m_pFilteringTable->ep, IPA_IP_v6, 1);
					/* save v4 firewall filter rule handler */
					IPACM_LOG(IPACM_LOG_INFO, "flt rule hdl0=0x%x, status=0x%x\n", m_pFilteringTable->rules[0].flt_rule_hdl, m_pFilteringTable->rules[0].status);
					ul_firewall->ul_firewall_handle[ul_firewall->num_ul_firewall_installed++] = m_pFilteringTable->rules[0].flt_rule_hdl;
				}

				/* insert UDP rule*/
				flt_rule_entry.rule.attrib.u.v6.next_hdr = IPACM_FIREWALL_IPPROTO_UDP;
				memcpy(&(m_pFilteringTable->rules[0]), &flt_rule_entry, sizeof(struct ipa_flt_rule_add));
				if (false == m_filtering.AddFilteringRule(m_pFilteringTable))
				{
					IPACM_LOG(IPACM_LOG_ERR, "Error Adding Filtering rules, aborting...\n");
					res = IPACM_FAILURE;
					goto fail;
				}
				else
				{
					IPACM_Iface::ipacmcfg->increaseFltRuleCount(m_pFilteringTable->ep, IPA_IP_v6, 1);
					/* save v6 firewall filter rule handler */
					IPACM_LOG(IPACM_LOG_INFO, "flt rule hdl0=0x%x, status=0x%x\n", m_pFilteringTable->rules[0].flt_rule_hdl, m_pFilteringTable->rules[0].status);
					ul_firewall->ul_firewall_handle[ul_firewall->num_ul_firewall_installed++] = m_pFilteringTable->rules[0].flt_rule_hdl;
				}
			}
			else
			{
				memcpy(&(m_pFilteringTable->rules[0]), &flt_rule_entry, sizeof(struct ipa_flt_rule_add));
				if (false == m_filtering.AddFilteringRule(m_pFilteringTable))
				{
					IPACM_LOG(IPACM_LOG_ERR, "Error Adding Filtering rules, aborting...\n");
					res = IPACM_FAILURE;
					goto fail;
				}
				else
				{
					IPACM_Iface::ipacmcfg->increaseFltRuleCount(m_pFilteringTable->ep, IPA_IP_v6, 1);
					/* save v6 firewall filter rule handler */
					IPACM_LOG(IPACM_LOG_INFO, "flt rule hdl0=0x%x, status=0x%x\n", m_pFilteringTable->rules[0].flt_rule_hdl, m_pFilteringTable->rules[0].status);
					ul_firewall->ul_firewall_handle[ul_firewall->num_ul_firewall_installed++] = m_pFilteringTable->rules[0].flt_rule_hdl;
				}
			}
		}
	} /* end of firewall ipv6 filter rule add for loop*/

	if (!ipacmcfg->IsIpv6CTEnabled() &&
		(IPACM_Wan::check_dft_firewall_rules_attr_mask_ul(firewall_conf) ||
			firewall_conf->rule_action_accept))
	{
#ifndef FEATURE_VLAN_MPDN
		ul_firewall->ul_frag_installed = true;
#endif
		memset(m_pFilteringTable, 0, len);

		m_pFilteringTable->commit = 1;
		m_pFilteringTable->ep = rx_prop->rx[0].src_pipe;

		memset(&flt_rule_entry, 0, sizeof(struct ipa_flt_rule_add));

		if (firewall_conf->rule_action_accept != true)
			memcpy(&flt_rule_entry.rule.attrib, &rx_prop->rx[0].attrib, sizeof(struct ipa_rule_attrib));

		m_pFilteringTable->global = false;
		m_pFilteringTable->ip = IPA_IP_v6;
		m_pFilteringTable->num_rules = (uint8_t)1;

		flt_rule_entry.at_rear = false;

		flt_rule_entry.rule.hashable = false;

		flt_rule_entry.flt_rule_hdl = -1;
		flt_rule_entry.status = -1;
		flt_rule_entry.rule.action = IPA_PASS_TO_EXCEPTION;

		flt_rule_entry.rule.attrib.attrib_mask |= IPA_FLT_FRAGMENT;
#ifdef FEATURE_VLAN_MPDN
		flt_rule_entry.rule.attrib.attrib_mask |= IPA_FLT_SRC_ADDR;
		flt_rule_entry.rule.attrib.u.v6.src_addr[0] = v6_prefix[0];
		flt_rule_entry.rule.attrib.u.v6.src_addr[1] = v6_prefix[1];
		flt_rule_entry.rule.attrib.u.v6.src_addr[2] = 0x0;
		flt_rule_entry.rule.attrib.u.v6.src_addr[3] = 0x0;
		flt_rule_entry.rule.attrib.u.v6.src_addr_mask[0] = 0xFFFFFFFF;
		flt_rule_entry.rule.attrib.u.v6.src_addr_mask[1] = 0xFFFFFFFF;
		flt_rule_entry.rule.attrib.u.v6.src_addr_mask[2] = 0x0;
		flt_rule_entry.rule.attrib.u.v6.src_addr_mask[3] = 0x0;
#endif
		memcpy(&(m_pFilteringTable->rules[0]), &flt_rule_entry, sizeof(struct ipa_flt_rule_add));
		if (false == m_filtering.AddFilteringRule(m_pFilteringTable))
		{
			IPACM_LOG(IPACM_LOG_ERR, "Error Adding RuleTable(0) to Filtering, aborting...\n");
			res = IPACM_FAILURE;
			goto fail;
		}
		else
		{
			IPACM_Iface::ipacmcfg->increaseFltRuleCount(m_pFilteringTable->ep, IPA_IP_v6, 1);
			IPACM_LOG(IPACM_LOG_INFO, "flt rule hdl0=0x%x, status=0x%x\n", m_pFilteringTable->rules[0].flt_rule_hdl, m_pFilteringTable->rules[0].status);
#ifdef FEATURE_VLAN_MPDN
			ul_firewall->ul_frag_handle[ul_firewall->num_ul_frag_installed++] = m_pFilteringTable->rules[0].flt_rule_hdl;
#else
			ul_firewall->ul_frag_handle = m_pFilteringTable->rules[0].flt_rule_hdl;
#endif
		}
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "Configured and installed (%d) UL firewall rules on pipe (%d)\n \n",
		ul_firewall->num_ul_firewall_installed,
		(int)m_pFilteringTable->ep);
	IPACM_LOG(IPACM_LOG_DEBUG, "Firewall Status (%d)\n", firewall_conf->firewall_enable);
fail:
	if(m_pFilteringTable != NULL)
	{
		free(m_pFilteringTable);
	}
	return res;
}

/* v6-blk-list: install exception rule
 * v6-wht-list: new change to also install exception rule */
int IPACM_Lan::config_sw_allow_excep_flt_rules_ul(IPACM_firewall_conf_t* firewall_conf,
				ul_firewall_t *ul_firewall, int vid)
{
	struct ipa_flt_rule_add flt_rule_entry;
	int len = 0, i;
	int res = IPACM_SUCCESS;

	if (rx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "No rx properties registered for iface %s\n", dev_name);
		return IPACM_SUCCESS;
	}

#ifdef FEATURE_VLAN_MPDN
	uint32_t v6_prefix[2];
	if(IPACM_Wan::GetV6PrefixByVid(vid, v6_prefix))
	{
		IPACM_LOG(IPACM_LOG_ERR, "couldn't get v6 prefix for vid %d\n", vid);
		return IPACM_FAILURE;
	}
#endif

	/* construct ipa_ioc_add_flt_rule with N firewall rules */
	ipa_ioc_add_flt_rule *m_pFilteringTable = NULL;
	len = sizeof(struct ipa_ioc_add_flt_rule) + 1 * sizeof(struct ipa_flt_rule_add);
	m_pFilteringTable = (struct ipa_ioc_add_flt_rule *)calloc(1, len);

	if (!m_pFilteringTable)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Error Locate ipa_flt_rule_add memory...\n");
		return IPACM_FAILURE;
	}

	if (false == m_routing.GetRoutingTable(&IPACM_Iface::ipacmcfg->rt_tbl_wan_v6))
	{
		IPACM_LOG(IPACM_LOG_ERR, "m_routing.GetRoutingTable(rt_tbl_wan_v6) Failed.\n");
		res = IPACM_FAILURE;
		goto fail;
	}

	if(ul_firewall->num_ul_firewall_installed >= IPACM_MAX_FIREWALL_ENTRIES)
	{
		IPACM_LOG(IPACM_LOG_ERR, "reached MAX num of UL FW rules for ep, skipping pdn firewall (vid %d)\n", vid);
		res = IPACM_FAILURE;
		goto fail;
	}

	memset(m_pFilteringTable, 0, len);
	m_pFilteringTable->commit = 1;
	m_pFilteringTable->ep = rx_prop->rx[0].src_pipe;
	m_pFilteringTable->global = false;
	m_pFilteringTable->ip = IPA_IP_v6;
	m_pFilteringTable->num_rules = (uint8_t)1;

	for (i = 0; i < firewall_conf->num_extd_firewall_entries; i++)
	{
		if(ul_firewall->num_ul_firewall_installed >= (IPACM_MAX_FIREWALL_ENTRIES - 1))
		{
			IPACM_LOG(IPACM_LOG_ERR, "reached MAX num of UL FW rules for ep, breaking\n");
			break;
		}
		if (firewall_conf->extd_firewall_entries[i].ip_vsn == 6 &&
			firewall_conf->extd_firewall_entries[i].firewall_direction ==
			IPACM_MSGR_UL_FIREWALL)
		{

#ifdef FEATURE_IPV6_NAT
			// in ipv6_nat_enable=false case, ignore the firewall rules if it's specific to v6nat
			if(firewall_conf->extd_firewall_entries[i].IPV6NatEnabledfw)
				continue;
#endif
			memset(&flt_rule_entry, 0, sizeof(struct ipa_flt_rule_add));
			flt_rule_entry.at_rear = false;
			flt_rule_entry.flt_rule_hdl = -1;
			flt_rule_entry.status = -1;

			if(firewall_conf->extd_firewall_entries[i].SWAllowed_ex == true)
			{
				flt_rule_entry.rule.action = IPA_PASS_TO_EXCEPTION;
			}
			else
			{
				continue;
			}

			flt_rule_entry.rule.hashable = true;

			flt_rule_entry.rule.rt_tbl_hdl = IPACM_Iface::ipacmcfg->rt_tbl_wan_v6.hdl;
			memcpy(&flt_rule_entry.rule.attrib,
			&firewall_conf->extd_firewall_entries[i].attrib,
			sizeof(struct ipa_rule_attrib));

			flt_rule_entry.rule.attrib.attrib_mask |= rx_prop->rx[0].attrib.attrib_mask;
			flt_rule_entry.rule.attrib.meta_data_mask = rx_prop->rx[0].attrib.meta_data_mask;
			flt_rule_entry.rule.attrib.meta_data = rx_prop->rx[0].attrib.meta_data;
#ifdef FEATURE_VLAN_MPDN
			flt_rule_entry.rule.attrib.attrib_mask |= IPA_FLT_SRC_ADDR;
			flt_rule_entry.rule.attrib.u.v6.src_addr[0] = v6_prefix[0];
			flt_rule_entry.rule.attrib.u.v6.src_addr[1] = v6_prefix[1];
			flt_rule_entry.rule.attrib.u.v6.src_addr[2] = 0x0;
			flt_rule_entry.rule.attrib.u.v6.src_addr[3] = 0x0;
			flt_rule_entry.rule.attrib.u.v6.src_addr_mask[0] = 0xFFFFFFFF;
			flt_rule_entry.rule.attrib.u.v6.src_addr_mask[1] = 0xFFFFFFFF;
			flt_rule_entry.rule.attrib.u.v6.src_addr_mask[2] = 0x0;
			flt_rule_entry.rule.attrib.u.v6.src_addr_mask[3] = 0x0;
#endif

			/* check if the rule is define as TCP/UDP */
			if (firewall_conf->extd_firewall_entries[i].attrib.u.v6.next_hdr == IPACM_FIREWALL_IPPROTO_TCP_UDP)
			{
				/* insert TCP rule*/
				flt_rule_entry.rule.attrib.u.v6.next_hdr = IPACM_FIREWALL_IPPROTO_TCP;
				memcpy(&(m_pFilteringTable->rules[0]), &flt_rule_entry, sizeof(struct ipa_flt_rule_add));
				if (false == m_filtering.AddFilteringRule(m_pFilteringTable))
				{
					IPACM_LOG(IPACM_LOG_ERR, "Error Adding Filtering rules, aborting...\n");
					res = IPACM_FAILURE;
					goto fail;
				}
				else
				{
					IPACM_Iface::ipacmcfg->increaseFltRuleCount(m_pFilteringTable->ep, IPA_IP_v6, 1);
					/* save v4 firewall filter rule handler */
					IPACM_LOG(IPACM_LOG_DEBUG, "flt rule hdl0=0x%x, status=0x%x\n", m_pFilteringTable->rules[0].flt_rule_hdl, m_pFilteringTable->rules[0].status);
					ul_firewall->ul_firewall_handle[ul_firewall->num_ul_firewall_installed++] = m_pFilteringTable->rules[0].flt_rule_hdl;
				}

				/* insert UDP rule*/
				flt_rule_entry.rule.attrib.u.v6.next_hdr = IPACM_FIREWALL_IPPROTO_UDP;
				memcpy(&(m_pFilteringTable->rules[0]), &flt_rule_entry, sizeof(struct ipa_flt_rule_add));
				if (false == m_filtering.AddFilteringRule(m_pFilteringTable))
				{
					IPACM_LOG(IPACM_LOG_ERR, "Error Adding Filtering rules, aborting...\n");
					res = IPACM_FAILURE;
					goto fail;
				}
				else
				{
					IPACM_Iface::ipacmcfg->increaseFltRuleCount(m_pFilteringTable->ep, IPA_IP_v6, 1);
					/* save v6 firewall filter rule handler */
					IPACM_LOG(IPACM_LOG_DEBUG, "flt rule hdl0=0x%x, status=0x%x\n", m_pFilteringTable->rules[0].flt_rule_hdl, m_pFilteringTable->rules[0].status);
					ul_firewall->ul_firewall_handle[ul_firewall->num_ul_firewall_installed++] = m_pFilteringTable->rules[0].flt_rule_hdl;
				}
			}
			else
			{
				memcpy(&(m_pFilteringTable->rules[0]), &flt_rule_entry, sizeof(struct ipa_flt_rule_add));
				if (false == m_filtering.AddFilteringRule(m_pFilteringTable))
				{
					IPACM_LOG(IPACM_LOG_ERR, "Error Adding Filtering rules, aborting...\n");
					res = IPACM_FAILURE;
					goto fail;
				}
				else
				{
					IPACM_Iface::ipacmcfg->increaseFltRuleCount(m_pFilteringTable->ep, IPA_IP_v6, 1);
					/* save v6 firewall filter rule handler */
					IPACM_LOG(IPACM_LOG_DEBUG, "flt rule hdl0=0x%x, status=0x%x\n", m_pFilteringTable->rules[0].flt_rule_hdl, m_pFilteringTable->rules[0].status);
					ul_firewall->ul_firewall_handle[ul_firewall->num_ul_firewall_installed++] = m_pFilteringTable->rules[0].flt_rule_hdl;
				}
			}
		}
	} /* end of firewall ipv6 filter rule add for loop*/
fail:
	if(m_pFilteringTable != NULL)
	{
		free(m_pFilteringTable);
	}
	return res;
}
int IPACM_Lan::configure_v6_ul_firewall_one_profile(IPACM_firewall_conf_t* firewall_conf, bool isDefault, int vid)
{
	bool q6_firewall = false;

	if(isDefault)
	{
		/* default profile might be in STA mode */
		if(IPACM_Wan::backhaul_is_sta_mode == false && firewall_conf->rule_action_accept)
			q6_firewall = true;
		IPACM_LOG(IPACM_LOG_DEBUG,"default: STA %d, action %d\n", IPACM_Wan::backhaul_is_sta_mode, firewall_conf->rule_action_accept);
	}
	else
	{
		if(firewall_conf->rule_action_accept)
			q6_firewall = true;
		IPACM_LOG(IPACM_LOG_DEBUG,"non default: action %d\n", firewall_conf->rule_action_accept);
	}

	memset(IPACM_Wan::firewall_flt_rule_v6_ul,
		0, (IPACM_MAX_FIREWALL_ENTRIES + 1) * sizeof(ipa_flt_rule_add));

	if(q6_firewall) /* LTE && whitelist ?? */
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "firewall for vid %d shall be installed on Q6 side\n", vid);
		/* Configure and send the firewall filter table to Q6*/
		if(config_dft_firewall_rules_ul_ex(firewall_conf, IPACM_Wan::firewall_flt_rule_v6_ul, vid))
		{
			IPACM_LOG(IPACM_LOG_ERR, "failed configuring Q6 firewall for vid %d\n", vid);
			return IPACM_FAILURE;
		}
#ifndef IPA_V6_UL_WL_FIREWALL_HANDLE
		/* send fragments to exception since Q6 FW doesn't handle fragments */
		config_wan_frag_firewall_rule_ul_ex(&iface_ul_firewall, vid);
		IPACM_LOG(IPACM_LOG_DEBUG, "New config rules sent to Q6\n");
#endif //IPA_V6_UL_WL_FIREWALL_HANDLE
	}
	else
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "firewall for vid %d shall be installed on %s prod pipe\n", vid, dev_name);
		/* Config and install it on pipes directly, since it is Blacklisted */
		IPACM_LOG(IPACM_LOG_DEBUG, "Send indication to Q6 to disable UL firewall\n");
		disable_dft_firewall_rules_ul_ex(vid);
		config_dft_firewall_rules_ul(firewall_conf, &iface_ul_firewall, vid);
	}

	IPACM_LOG(IPACM_LOG_INFO, "finished configuring UL FW for vid %d on %s, is_default %d\n", vid, q6_firewall?"Q6":"LAN prod", isDefault);
	return IPACM_SUCCESS;
}

/*
 * configure IPv6 UL firewall for all PDNs relevant for this LAN from scratch.
 * rules are installed either on this LAN prod pipe or on Q6 routing table
 * depends on the specific PDN configuration.
 */
void IPACM_Lan::configure_v6_ul_firewall(void)
{
	IPACM_firewall_conf_t *firewall_config = NULL;
	int default_vid = 0, ret;

	if (IPACM_Iface::ipacmcfg->ipv6_nat_enable)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "IPv6 NAT is enable. Don't configure firewall rule\n");
		return;
	}

	/* now read XML and rebuild FW for all PDNs */
	if(IPACM_Wan::read_firewall_filter_rules_ul())
	{
		IPACM_LOG(IPACM_LOG_ERR, "failed configuring UL firewall\n");
		return;
	}

	/* first of all clear LAN pipe frag, catch all and FW rules if installed */
	delete_uplink_filter_rule_ul(&iface_ul_firewall);

#ifdef IPA_V6_UL_WL_FIREWALL_HANDLE
	/* Delete Q6 UL rules */
#ifdef FEATURE_VLAN_MPDN
	if((IPACM_Iface::ipacmcfg->iface_in_vlan_mode(dev_name)) &&
				(IPACM_Iface::ipacmcfg->ipacm_mpdn_enable == TRUE))
	{
		if(is_any_mux_up(IPA_IP_v6))
		{
			IPACM_LOG(IPACM_LOG_INFO, "Vlan config - delete all modem ul rules (v6) to handle new firewall config\n");
			if(del_ul_flt_rules(IPA_IP_v6))
				return;

			for(int i = 0; i < IPA_MAX_NUM_HW_PDNS; i++)
			{
				if(v6_mux_up[i].mux_id)
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "mux %d up, notify modem we deleted v6 flt rules\n", v6_mux_up[i].mux_id);
					if (notify_flt_removed(v6_mux_up[i].mux_id))
						return;
				}
			}
		}
	}
	else
#endif
	{
		IPACM_LOG(IPACM_LOG_INFO, " delete all modem ul rules (v6) to handle new frewall config\n");
		if(del_ul_flt_rules(IPA_IP_v6))
			return;

		if(notify_flt_removed(IPACM_Iface::ipacmcfg->GetQmapId()))
			return;
	}

#endif

	if(IPACM_Wan::isWanUP_V6(ipa_if_num))
	{
		firewall_config = IPACM_Wan::get_default_profile_firewall_conf_ul(&default_vid);
		if(!firewall_config)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Failed getting default profile config\n");
			return;
		}
		if(firewall_config->firewall_enable)
		{
			if(configure_v6_ul_firewall_one_profile(firewall_config, true, default_vid))
			{
				IPACM_LOG(IPACM_LOG_ERR, "Failed configuring default profile UL firewall, vid %d\n", default_vid);
			}
		}
		else
		{
			IPACM_LOG(IPACM_LOG_INFO, "default profile firewall is disabled, disable Q6 firewall\n");
			disable_dft_firewall_rules_ul_ex(default_vid);
		}

		if(firewall_config->SWAllowed)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "default profile SWAllowed enabled\n");
			config_sw_allow_excep_flt_rules_ul(firewall_config, &iface_ul_firewall, default_vid);
		}
	}
#ifdef FEATURE_VLAN_MPDN
	uint16_t Ids[IPA_MAX_NUM_OFFLOAD_VLANS];

	if(IPACM_Iface::ipacmcfg->get_iface_vlan_ids(dev_name, Ids))
	{
		IPACM_LOG(IPACM_LOG_ERR, "failed getting vlan ids for iface %s\n", dev_name);
		return;
	}

	for(int i = 0; i < IPA_MAX_NUM_OFFLOAD_VLANS; i++)
	{
		if(Ids[i] != 0)
		{
			if(Ids[i] == default_vid)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "already handled default pdn, skip...\n");
				continue;
			}

			firewall_config = IPACM_Wan::get_firewall_conf_by_vid_ul(Ids[i]);
			if(!firewall_config)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "no v6 vlan up PDN for Id %d\n", Ids[i]);
				continue;
			}
			if(firewall_config->firewall_enable)
			{
				if(configure_v6_ul_firewall_one_profile(firewall_config, false, Ids[i]))
				{
					IPACM_LOG(IPACM_LOG_ERR, "Failed configuring default profile UL firewall, vid %d\n", Ids[i]);
				}
			}
			else
			{
				IPACM_LOG(IPACM_LOG_INFO, "firewall is disabled for VID %d, disable Q6 firewall\n",Ids[i]);
				disable_dft_firewall_rules_ul_ex(Ids[i]);
			}

			if(firewall_config->SWAllowed)
			{
				config_sw_allow_excep_flt_rules_ul(firewall_config, &iface_ul_firewall, Ids[i]);
			}
		}
	}
#endif
}
#endif //FEATURE_IPACM_UL_FIREWALL
#ifdef FEATURE_IPACM_PER_CLIENT_STATS
#ifdef IPA_HW_FNR_STATS
int IPACM_Lan::install_uplink_filter_rule_per_client_v2
(
	ipacm_ext_prop* prop,
	ipa_ip_type iptype,
	uint8_t xlat_mux_id,
	uint8_t *mac_addr,
	uint8_t ul_cnt_idx,
	ipa_ioc_add_flt_rule *fw_q6_rules,
	bool isFirewall
)
{
	struct ipa_flt_rule_add_v2 flt_rule_entry;
	int len = 0, cnt, ret = IPACM_SUCCESS;
	struct ipa_ioc_add_flt_rule_v2 *pFilteringTable;
	int fd;
	int i, index = 0, idx = 0, j;
	uint32_t value = 0;
	int clnt_indx;
	uint8_t num_offset_meq_128 = 0;
	struct ipa_ipfltr_mask_eq_128 *offset_meq_128 = NULL;
	int total_rules = 0, v6_xlat_ul_rules = 0, install_total_rules = 0;
	enum ipa_flt_action action_cache;

	IPACM_LOG(IPACM_LOG_DEBUG, "Set modem UL flt rules\n");

	if (rx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "No rx properties registered for iface %s\n", dev_name);
		return IPACM_SUCCESS;
	}

	if(isFirewall)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "Per client rules to be installed for V6 UL firewall\n");
		if ((fw_q6_rules == NULL) || (fw_q6_rules->num_rules <= 0))
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "No firewall rules\n");
			return IPACM_SUCCESS;
		}
		if (fw_q6_rules->num_rules > IPACM_MAX_V6_UL_WL_FIREWALL_ENTRIES)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Error: number of modem UL rules > IPACM_MAX_V6_UL_WL_FIREWALL_ENTRIES, aborting...\n");
			return IPACM_FAILURE;
		}
		total_rules =  fw_q6_rules->num_rules;
	}
	else
	{
		if(prop == NULL || prop->num_ext_props <= 0)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "No extended property.\n");
			return IPACM_SUCCESS;
		}
		if (prop->num_ext_props > MAX_WAN_UL_FILTER_RULES)
		{
			IPACM_LOG(IPACM_LOG_ERR, "number of modem UL rules > MAX_WAN_UL_FILTER_RULES, aborting...\n");
			close(fd);
			return IPACM_FAILURE;
		}
		total_rules = prop->num_ext_props;
	}

	/*for IPv6CT enabled mode, duplicate the pass to NAT modem UL rules and change to pass to route for XLAT packets */
	if (iptype == IPA_IP_v6 && IPACM_Iface::ipacmcfg->IsIpv6CTEnabled())
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "IPv6CT is enabled, need pass to route modem UL rules for XLAT packets\n");
		for(i = 0; i < total_rules; i++)
			if(prop->prop[i].action != IPA_PASS_TO_EXCEPTION)
				v6_xlat_ul_rules++;

		install_total_rules = total_rules + v6_xlat_ul_rules;
		IPACM_LOG(IPACM_LOG_DEBUG, "Need %d additional XLAT rules %d total_rules and %d rules_to_install\n", v6_xlat_ul_rules, total_rules, install_total_rules);
	}
	else
	{
		install_total_rules = total_rules;
		IPACM_LOG(IPACM_LOG_DEBUG, "Need %d additional XLAT rules %d total_rules and %d rules_to_install\n", v6_xlat_ul_rules, total_rules, install_total_rules);
	}
	clnt_indx = get_eth_client_index(mac_addr);

	if (clnt_indx == IPACM_INVALID_INDEX)
	{
		IPACM_LOG(IPACM_LOG_INFO, "eth client not found/attached \n");
		return IPACM_FAILURE;
	}

	if (get_client_memptr(eth_client, clnt_indx)->lan_stats_idx == -1)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Invalid LAN Stats idx for ethernet client:%d \n", clnt_indx);
		return IPACM_FAILURE;
	}

	fd = open(IPA_DEVICE_NAME, O_RDWR);
	if (fd < 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed opening %s.\n", IPA_DEVICE_NAME);
		return IPACM_FAILURE;
	}

	len = sizeof(struct ipa_ioc_add_flt_rule_v2);
	pFilteringTable = (struct ipa_ioc_add_flt_rule_v2*)calloc(1, len);
	if (pFilteringTable == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Error Locate ipa_flt_rule_add memory...\n");
		close(fd);
		return IPACM_FAILURE;
	}

	/* Add multiple pipe support by iterating through all the rx pipes */
	for (j = 0; j < rx_prop->num_rx_props && j < IPA_MAX_NUM_PROPS * 2; j++)
	{
		if (iptype != rx_prop->rx[j].ip)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Not matching ip %d, rx ip type %d, continue to next rx prop %d\n",
				iptype, rx_prop->rx[j].ip, j);
			continue;
		}

		idx = j;
		IPACM_LOG(IPACM_LOG_DEBUG, "Install rules at idx %d\n", idx);

		index = 0;
		memset(pFilteringTable, 0, len);

		pFilteringTable->rules = (uintptr_t)calloc(install_total_rules, sizeof(struct ipa_flt_rule_add_v2));
		if (!pFilteringTable->rules) {
			IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate memory for filtering rules\n");
			ret = IPACM_FAILURE;
			goto fail;
		}

		pFilteringTable->commit = 1;
		pFilteringTable->ep = rx_prop->rx[idx].src_pipe;
		pFilteringTable->global = false;
		pFilteringTable->ip = iptype;
		pFilteringTable->num_rules = install_total_rules;
		pFilteringTable->flt_rule_size = sizeof(struct ipa_flt_rule_add_v2);

		memset(&flt_rule_entry, 0, sizeof(struct ipa_flt_rule_add_v2)); // Zero All Fields

		flt_rule_entry.at_rear = 1;
		if (flt_rule_entry.rule.eq_attrib.ipv4_frag_eq_present)
			flt_rule_entry.at_rear = 0;
		flt_rule_entry.flt_rule_hdl = -1;
		flt_rule_entry.status = -1;

		flt_rule_entry.rule.retain_hdr = 0;
		flt_rule_entry.rule.to_uc = 0;
		flt_rule_entry.rule.eq_attrib_type = 1;
		flt_rule_entry.rule.enable_stats = true;
		flt_rule_entry.rule.cnt_idx = ul_cnt_idx;
		IPACM_LOG(IPACM_LOG_INFO, "fnr : top: flt enable stats = %d, ul cnt index = %u, ep = %d\n", flt_rule_entry.rule.enable_stats, flt_rule_entry.rule.cnt_idx,
			pFilteringTable->ep);

		if(iptype == IPA_IP_v4)
		{
			if (ipa_if_cate == ODU_IF && IPACM_Wan::isWan_Bridge_Mode())
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "WAN, ODU are in bridge mode \n");
				flt_rule_entry.rule.action = IPA_PASS_TO_ROUTING;
			}
			else
			{
				flt_rule_entry.rule.action = IPA_PASS_TO_SRC_NAT;

				/* NAT block will set the proper MUX ID in the metadata according to the relevant PDN */
				if(IPACM_Iface::ipacmcfg->GetIPAVer() >= IPA_HW_v4_0)
					flt_rule_entry.rule.set_metadata = true;
			}
		}
		else if(iptype == IPA_IP_v6)
		{
#ifdef FEATURE_IPV6_NAT
			/* for v6 nat, second pass should go directly to RT block */
			if(IPACM_Iface::ipacmcfg->ipv6_nat_enable)
				flt_rule_entry.rule.action = IPA_PASS_TO_ROUTING;
			else
#endif
				flt_rule_entry.rule.action = IPACM_Iface::ipacmcfg->IsIpv6CTEnabled()?
						IPA_PASS_TO_SRC_NAT : IPA_PASS_TO_ROUTING;
		}
		else
		{
			IPACM_LOG(IPACM_LOG_ERR, "IP type is not expected.\n");
			ret = IPACM_FAILURE;
			goto fail;
		}

		action_cache = flt_rule_entry.rule.action;
		for(cnt=0; cnt < total_rules && index < install_total_rules; cnt++)
		{
			if (isFirewall)
			{
				memcpy(&flt_rule_entry.rule.eq_attrib,
						&fw_q6_rules->rules[cnt].rule.eq_attrib,
						sizeof(fw_q6_rules->rules[cnt].rule.eq_attrib));
				flt_rule_entry.rule.rt_tbl_idx = fw_q6_rules->rules[cnt].rule.rt_tbl_idx;

				IPACM_LOG(IPACM_LOG_DEBUG, "rule: %d has rule_id %d\n",
						index, fw_q6_rules->rules[cnt].rule.rule_id);

				flt_rule_entry.rule.hashable = fw_q6_rules->rules[cnt].rule.hashable;
				flt_rule_entry.rule.rule_id = fw_q6_rules->rules[cnt].rule.rule_id;
			}
			else
			{
				memcpy(&flt_rule_entry.rule.eq_attrib,
						&prop->prop[cnt].eq_attrib,
						sizeof(prop->prop[cnt].eq_attrib));
				flt_rule_entry.rule.rt_tbl_idx = prop->prop[cnt].rt_tbl_idx;

				IPACM_LOG(IPACM_LOG_DEBUG, "rule: %d has rule_id %d\n",
						index, prop->prop[cnt].rule_id);

				flt_rule_entry.rule.hashable = prop->prop[cnt].is_rule_hashable;
				flt_rule_entry.rule.rule_id = prop->prop[cnt].rule_id;
			}
			IPACM_LOG(IPACM_LOG_DEBUG, "Modified rule: %d has rule_id %d\n", index, flt_rule_entry.rule.rule_id);

			/* Check if we can add the MAC address rule. */
			if (num_offset_meq_128 == IPA_IPFLTR_NUM_MEQ_128_EQNS)
			{
				IPACM_LOG(IPACM_LOG_ERR, "128 bit equations not available.\n");
				ret = IPACM_FAILURE;
				goto fail;
			}
			num_offset_meq_128 = flt_rule_entry.rule.eq_attrib.num_offset_meq_128;
			offset_meq_128 = &flt_rule_entry.rule.eq_attrib.offset_meq_128[num_offset_meq_128];
			if(rx_prop->rx[idx].hdr_l2_type == IPA_HDR_L2_ETHERNET_II)
			{
				offset_meq_128->offset = -8;
			}
			else if(rx_prop->rx[idx].hdr_l2_type == IPA_HDR_L2_802_1Q)
			{
				offset_meq_128->offset = -12;
			}
			else
			{
				offset_meq_128->offset = -16;
			}

			for (i = 0; i < 10; i++)
			{
				offset_meq_128->mask[i] = 0;
				offset_meq_128->value[i] = 0;
			}

			memset(&offset_meq_128->mask[10], 0xFF, ETH_ALEN);

			for ( i = 0; i < ETH_ALEN; i++)
				offset_meq_128->value[10+i] = mac_addr[ETH_ALEN-(i+1)];

			if (num_offset_meq_128 == 0)
				flt_rule_entry.rule.eq_attrib.rule_eq_bitmap |= (1<<3);
			else
				flt_rule_entry.rule.eq_attrib.rule_eq_bitmap |= (1<<4);

			flt_rule_entry.rule.eq_attrib.num_offset_meq_128++;
			flt_rule_entry.rule.enable_stats = true;
			flt_rule_entry.rule.cnt_idx = ul_cnt_idx;
			IPACM_LOG(IPACM_LOG_ERR, "fnr : top: flt rule entry enable stats = %d, ul cnt index = %u\n", flt_rule_entry.rule.enable_stats, flt_rule_entry.rule.cnt_idx);
			/* Handle XLAT configuration */
			if ((!isFirewall) && (iptype == IPA_IP_v4) && prop->prop[cnt].is_xlat_rule && (xlat_mux_id != 0))
			{
					/* fill the value of meta-data */
				value = xlat_mux_id;
				flt_rule_entry.rule.eq_attrib.metadata_meq32_present = 1;
				flt_rule_entry.rule.eq_attrib.metadata_meq32.offset = 0;
				flt_rule_entry.rule.eq_attrib.metadata_meq32.value = (value & 0xFF) << 16;
				flt_rule_entry.rule.eq_attrib.metadata_meq32.mask = 0x00FF0000;
				IPACM_LOG(IPACM_LOG_DEBUG, "xlat meta-data is modified for rule: %d has rule_id %d with xlat_mux_id: %d\n",
						index, prop->prop[cnt].rule_id, xlat_mux_id);
			}

			if(rx_prop->rx[idx].attrib.attrib_mask & IPA_FLT_META_DATA)	//turn on meta-data equation
			{
				flt_rule_entry.rule.eq_attrib.rule_eq_bitmap |= (1<<9);
				flt_rule_entry.rule.eq_attrib.metadata_meq32_present = 1;
				flt_rule_entry.rule.eq_attrib.metadata_meq32.offset = 0;
				flt_rule_entry.rule.eq_attrib.metadata_meq32.value |= rx_prop->rx[idx].attrib.meta_data;
				flt_rule_entry.rule.eq_attrib.metadata_meq32.mask |= rx_prop->rx[idx].attrib.meta_data_mask;
			}
			UapiHelper::ruleTtlUpdateSet(flt_rule_entry.rule);
			IPACM_LOG(IPACM_LOG_DEBUG, "ttl_update = %u\n", flt_rule_entry.rule.ttl_update);
			memcpy((void *)pFilteringTable->rules + (index * sizeof(struct ipa_flt_rule_add_v2)),
				&flt_rule_entry, sizeof(flt_rule_entry));
			index++;

			//for IPv6CT enabled and XLAT, add a duplicate rule above that will let XLAT packets go to routing instead of NAT
			if (iptype == IPA_IP_v6 && IPACM_Iface::ipacmcfg->IsIpv6CTEnabled() &&
				prop->prop[cnt].action != IPA_PASS_TO_EXCEPTION)
			{
				//duplicate the old rule to new index
				memcpy((void *)pFilteringTable->rules + (index * sizeof(struct ipa_flt_rule_add_v2)),
					&flt_rule_entry, sizeof(flt_rule_entry));

				//change old rule to pass to route and non hashable
				flt_rule_entry.rule.action = IPA_PASS_TO_ROUTING;
				flt_rule_entry.rule.hashable = false;

				//add the eth header equation for v4 to the old rule
				int meq32_n = flt_rule_entry.rule.eq_attrib.num_offset_meq_32;

				if (meq32_n + 1 > IPA_IPFLTR_NUM_MEQ_32_EQNS)
				{
					IPACM_LOG(IPACM_LOG_ERR, "Can't add another meq_32 equation to this rule\n");
					memcpy((void *)pFilteringTable->rules + (index * sizeof(struct ipa_flt_rule_add_v2)),
						&flt_rule_entry, sizeof(flt_rule_entry));
					continue;
				}

				flt_rule_entry.rule.eq_attrib.offset_meq_32[meq32_n].offset = -4;
				flt_rule_entry.rule.eq_attrib.offset_meq_32[meq32_n].mask = 0xFFFF;
				flt_rule_entry.rule.eq_attrib.offset_meq_32[meq32_n].value = ETH_P_IP;

				//Add the bitmap that will point to the new meq32 eq
				if (meq32_n == 0)
					flt_rule_entry.rule.eq_attrib.rule_eq_bitmap |= (1<<5);
				else
					flt_rule_entry.rule.eq_attrib.rule_eq_bitmap |= (1<<6);

				flt_rule_entry.rule.eq_attrib.num_offset_meq_32++;

				//overwrite the old rule and increment the rule count
				memcpy((void *)pFilteringTable->rules + ((index -1) * sizeof(struct ipa_flt_rule_add_v2)),
					&flt_rule_entry, sizeof(flt_rule_entry));
				index++;
				flt_rule_entry.rule.action = action_cache;
			}
		}

		if(false == m_filtering.addRules(pFilteringTable))
		{
			IPACM_LOG(IPACM_LOG_ERR, "Error Adding RuleTable to Filtering, aborting...\n");
			ret = IPACM_FAILURE;
			goto fail;
		}
		else
		{
			if(iptype == IPA_IP_v4)
			{
				for(i=0; i < pFilteringTable->num_rules; i++)
				{
					get_client_memptr(eth_client, clnt_indx)->wan_ul_fl_rule_hdl_v4[idx/2][i] =
						((struct ipa_flt_rule_add_v2 *)pFilteringTable->rules)[i].flt_rule_hdl;
				}
				get_client_memptr(eth_client, clnt_indx)->ipv4_ul_rules_set = true;
			}
			else if(iptype == IPA_IP_v6)
			{
				for(i=0; i < pFilteringTable->num_rules; i++)
				{
					get_client_memptr(eth_client, clnt_indx)->wan_ul_fl_rule_hdl_v6[idx/2][i] =
						((struct ipa_flt_rule_add_v2 *)pFilteringTable->rules)[i].flt_rule_hdl;
				}
				get_client_memptr(eth_client, clnt_indx)->ipv6_ul_rules_set = true;
			}
			else
			{
				IPACM_LOG(IPACM_LOG_ERR, "IP type is not expected.\n");
				goto fail;
			}
		}
	}

fail:

	if(pFilteringTable)
	{
		if(pFilteringTable->rules)
			free((void *)pFilteringTable->rules);
		free(pFilteringTable);
	}
	close(fd);
	return ret;
}
#endif //IPA_HW_FNR_STATS

/* install UL filter rule from Q6 per client */
int IPACM_Lan::install_uplink_filter_rule_per_client
(
	ipacm_ext_prop* prop,
	ipa_ip_type iptype,
	uint8_t xlat_mux_id,
	uint8_t *mac_addr
)
{
	struct ipa_flt_rule_add_v2 flt_rule_entry{}, *rulesPtr = nullptr;
	int len = 0, cnt, ret = IPACM_SUCCESS;
	struct ipa_ioc_add_flt_rule_v2 pFilteringTable{};
	int fd;
	int i, index = 0,j = 0,idx = 0;
	uint32_t value = 0;
	int clnt_indx;
	uint8_t num_offset_meq_128 = 0;
	struct ipa_ipfltr_mask_eq_128 *offset_meq_128 = NULL;
	int total_rules, v6_xlat_ul_rules = 0;
	enum ipa_flt_action action_cache;

	IPACM_LOG(IPACM_LOG_DEBUG, "Set modem UL flt rules\n");

	if (rx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "No rx properties registered for iface %s\n", dev_name);
		return IPACM_SUCCESS;
	}

	if(prop == NULL || prop->num_ext_props <= 0)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "No extended property.\n");
		return IPACM_SUCCESS;
	}

	clnt_indx = get_eth_client_index(mac_addr);

	if (clnt_indx == IPACM_INVALID_INDEX)
	{
		IPACM_LOG(IPACM_LOG_WARN, "eth client not found/attached \n");
		return IPACM_FAILURE;
	}

	if (get_client_memptr(eth_client, clnt_indx)->lan_stats_idx == -1)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Invalid LAN Stats idx for ethernet client:%d \n", clnt_indx);
		return IPACM_FAILURE;
	}

	fd = open(IPA_DEVICE_NAME, O_RDWR);
	if (0 == fd)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed opening %s.\n", IPA_DEVICE_NAME);
		return IPACM_FAILURE;
	}
	if (prop->num_ext_props > MAX_WAN_UL_FILTER_RULES)
	{
		IPACM_LOG(IPACM_LOG_ERR, "number of modem UL rules > MAX_WAN_UL_FILTER_RULES, aborting...\n");
		close(fd);
		return IPACM_FAILURE;
	}

	total_rules = prop->num_ext_props;
	/*for IPv6CT enabled mode, duplicate the pass to NAT modem UL rules and change to pass to route for XLAT packets */
	if (iptype == IPA_IP_v6 && IPACM_Iface::ipacmcfg->IsIpv6CTEnabled())
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "IPv6CT is enabled, need pass to route modem UL rules for XLAT packets\n");
		for(i = 0; i < total_rules; i++)
			if(prop->prop[i].action != IPA_PASS_TO_EXCEPTION)
				v6_xlat_ul_rules++;

		total_rules = total_rules + v6_xlat_ul_rules;
		IPACM_LOG(IPACM_LOG_DEBUG, "Need %d additional XLAT rules\n", v6_xlat_ul_rules);
	}

	rulesPtr = reinterpret_cast<decltype(rulesPtr)>(malloc(sizeof(flt_rule_entry) * total_rules));
	if (!rulesPtr) {
		IPACM_LOG(IPACM_LOG_ERR, "malloc failed: %zu\n", sizeof(flt_rule_entry) * total_rules);
		close(fd);
		return IPACM_FAILURE;
	}

	/* Add multiple pipe support by iterating through all the rx pipes */
	for (j = 0; j < rx_prop->num_rx_props && j < IPA_MAX_NUM_PROPS * 2; j++)
	{
		if (iptype != rx_prop->rx[j].ip)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Not matching ip %d, rx ip type %d, continue to next rx prop %d\n",
				iptype, rx_prop->rx[j].ip, j);
			continue;
		}

		idx = j;
		IPACM_LOG(IPACM_LOG_DEBUG, "Install rules at idx %d\n", idx);

		memset(rulesPtr, 0, sizeof(flt_rule_entry) * total_rules);
		pFilteringTable.rules = reinterpret_cast<decltype(pFilteringTable.rules)>(rulesPtr);
		pFilteringTable.commit = 1;
		pFilteringTable.ep = rx_prop->rx[idx].src_pipe;
		pFilteringTable.global = false;
		pFilteringTable.ip = iptype;
		pFilteringTable.num_rules = total_rules;
		pFilteringTable.flt_rule_size = sizeof(flt_rule_entry);
		flt_rule_entry.at_rear = 1;
		if (flt_rule_entry.rule.eq_attrib.ipv4_frag_eq_present)
			flt_rule_entry.at_rear = 0;
		flt_rule_entry.flt_rule_hdl = -1;
		flt_rule_entry.status = -1;

		flt_rule_entry.rule.retain_hdr = 0;
		flt_rule_entry.rule.to_uc = 0;
		flt_rule_entry.rule.eq_attrib_type = 1;
		if(iptype == IPA_IP_v4)
		{
			if (ipa_if_cate == ODU_IF && IPACM_Wan::isWan_Bridge_Mode())
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "WAN, ODU are in bridge mode \n");
				flt_rule_entry.rule.action = IPA_PASS_TO_ROUTING;
			}
			else
			{
				flt_rule_entry.rule.action = IPA_PASS_TO_SRC_NAT;

				/* NAT block will set the proper MUX ID in the metadata according to the relevant PDN */
				if(IPACM_Iface::ipacmcfg->GetIPAVer() >= IPA_HW_v4_0)
					flt_rule_entry.rule.set_metadata = true;
			}
		}
		else if(iptype == IPA_IP_v6)
		{
#ifdef FEATURE_IPV6_NAT
			/* for v6 nat, second pass should go directly to RT block */
			if(IPACM_Iface::ipacmcfg->ipv6_nat_enable)
				flt_rule_entry.rule.action = IPA_PASS_TO_ROUTING;
			else
#endif
				flt_rule_entry.rule.action = IPACM_Iface::ipacmcfg->IsIpv6CTEnabled()?
						IPA_PASS_TO_SRC_NAT : IPA_PASS_TO_ROUTING;
		}
		else
		{
			IPACM_LOG(IPACM_LOG_ERR, "IP type is not expected.\n");
			ret = IPACM_FAILURE;
			goto fail;
		}

		action_cache = flt_rule_entry.rule.action;
		for(cnt=0; cnt < prop->num_ext_props && index < total_rules; cnt++)
		{
			memcpy(&flt_rule_entry.rule.eq_attrib,
						 &prop->prop[cnt].eq_attrib,
						 sizeof(prop->prop[cnt].eq_attrib));

			/* Check if we can add the MAC address rule. */
			if (flt_rule_entry.rule.eq_attrib.num_offset_meq_128 == IPA_IPFLTR_NUM_MEQ_128_EQNS)
			{
				IPACM_LOG(IPACM_LOG_ERR, "128 bit equations not available.\n");
				ret = IPACM_FAILURE;
				goto fail;
			}
			num_offset_meq_128 = flt_rule_entry.rule.eq_attrib.num_offset_meq_128;
			offset_meq_128 = &flt_rule_entry.rule.eq_attrib.offset_meq_128[num_offset_meq_128];
			if(rx_prop->rx[idx].hdr_l2_type == IPA_HDR_L2_ETHERNET_II)
			{
				offset_meq_128->offset = -8;
			}
			else
			{
				offset_meq_128->offset = -16;
			}

			for (i = 0; i < 10; i++)
			{
				offset_meq_128->mask[i] = 0;
				offset_meq_128->value[i] = 0;
			}

			memset(&offset_meq_128->mask[10], 0xFF, ETH_ALEN);

			for ( i = 0; i < ETH_ALEN; i++)
				offset_meq_128->value[10+i] = mac_addr[ETH_ALEN-(i+1)];

			if (num_offset_meq_128 == 0)
				flt_rule_entry.rule.eq_attrib.rule_eq_bitmap |= (1<<3);
			else
				flt_rule_entry.rule.eq_attrib.rule_eq_bitmap |= (1<<4);

			flt_rule_entry.rule.eq_attrib.num_offset_meq_128++;

			flt_rule_entry.rule.rt_tbl_idx = prop->prop[cnt].rt_tbl_idx;

			/* Handle XLAT configuration */
			if ((iptype == IPA_IP_v4) && prop->prop[cnt].is_xlat_rule && (xlat_mux_id != 0))
			{
				/* fill the value of meta-data */
				value = xlat_mux_id;
				flt_rule_entry.rule.eq_attrib.metadata_meq32_present = 1;
				flt_rule_entry.rule.eq_attrib.metadata_meq32.offset = 0;
				flt_rule_entry.rule.eq_attrib.metadata_meq32.value = (value & 0xFF) << 16;
				flt_rule_entry.rule.eq_attrib.metadata_meq32.mask = 0x00FF0000;
				IPACM_LOG(IPACM_LOG_DEBUG, "xlat meta-data is modified for rule: %d has rule_id %d with xlat_mux_id: %d\n",
						index, prop->prop[cnt].rule_id, xlat_mux_id);
			}
			IPACM_LOG(IPACM_LOG_DEBUG, "rule: %d has rule_id %d\n",
					index, prop->prop[cnt].rule_id);
			flt_rule_entry.rule.hashable = prop->prop[cnt].is_rule_hashable;
			flt_rule_entry.rule.rule_id = (prop->prop[cnt].rule_id & 0x1F) |
				(get_client_memptr(eth_client, clnt_indx)->lan_stats_idx << 5) | 0x200;
			IPACM_LOG(IPACM_LOG_DEBUG, "Modified rule: %d has rule_id %d\n",
				index, flt_rule_entry.rule.rule_id);
			if(rx_prop->rx[idx].attrib.attrib_mask & IPA_FLT_META_DATA)	//turn on meta-data equation
			{
				flt_rule_entry.rule.eq_attrib.rule_eq_bitmap |= (1<<9);
				flt_rule_entry.rule.eq_attrib.metadata_meq32_present = 1;
				flt_rule_entry.rule.eq_attrib.metadata_meq32.offset = 0;
				flt_rule_entry.rule.eq_attrib.metadata_meq32.value |= rx_prop->rx[idx].attrib.meta_data;
				flt_rule_entry.rule.eq_attrib.metadata_meq32.mask |= rx_prop->rx[idx].attrib.meta_data_mask;
			}
			UapiHelper::ruleTtlUpdateSet(flt_rule_entry.rule);
			IPACM_LOG(IPACM_LOG_DEBUG, "ttl_update = %u\n", flt_rule_entry.rule.ttl_update);
			rulesPtr[index] = flt_rule_entry;

			IPACM_LOG(IPACM_LOG_DEBUG, "Modem UL filtering rule %d has rule_id %d\n", index, prop->prop[cnt].rule_id);
			index++;

			//for IPv6CT enabled and XLAT, add a duplicate rule above that will let XLAT packets go to routing instead of NAT
			if (iptype == IPA_IP_v6 && IPACM_Iface::ipacmcfg->IsIpv6CTEnabled() &&
				prop->prop[cnt].action != IPA_PASS_TO_EXCEPTION)
			{
				//duplicate the old rule to new index
				rulesPtr[index] = flt_rule_entry;

				//change old rule to pass to route and non hashable
				flt_rule_entry.rule.action = IPA_PASS_TO_ROUTING;
				flt_rule_entry.rule.hashable = false;

				//add the eth header equation for v4 to the old rule
				int meq32_n = flt_rule_entry.rule.eq_attrib.num_offset_meq_32;

				if (meq32_n + 1 > IPA_IPFLTR_NUM_MEQ_32_EQNS)
				{
					IPACM_LOG(IPACM_LOG_ERR, "Can't add another meq_32 equation to this rule\n");
					rulesPtr[i] = flt_rule_entry;
					continue;
				}

				flt_rule_entry.rule.eq_attrib.offset_meq_32[meq32_n].offset = -4;
				flt_rule_entry.rule.eq_attrib.offset_meq_32[meq32_n].mask = 0xFFFF;
				flt_rule_entry.rule.eq_attrib.offset_meq_32[meq32_n].value = ETH_P_IP;

				//Add the bitmap that will point to the new meq32 eq
				if (meq32_n == 0)
					flt_rule_entry.rule.eq_attrib.rule_eq_bitmap |= (1<<5);
				else
					flt_rule_entry.rule.eq_attrib.rule_eq_bitmap |= (1<<6);

				flt_rule_entry.rule.eq_attrib.num_offset_meq_32++;

				//overwrite the old rule and increment the rule count
				rulesPtr[index - 1] = flt_rule_entry;
				index++;
				flt_rule_entry.rule.action = action_cache;
			}
		}

		if(!m_filtering.addRules(&pFilteringTable))
		{
			IPACM_LOG(IPACM_LOG_ERR, "Error Adding RuleTable to Filtering, aborting...\n");
			ret = IPACM_FAILURE;
			goto fail;
		}
		else
		{
			if(iptype == IPA_IP_v4)
			{
				for(i=0; i < pFilteringTable.num_rules; i++)
				{
					get_client_memptr(eth_client, clnt_indx)->wan_ul_fl_rule_hdl_v4[idx/2][i] = rulesPtr[i].flt_rule_hdl;
				}
				get_client_memptr(eth_client, clnt_indx)->ipv4_ul_rules_set = true;
			}
			else if(iptype == IPA_IP_v6)
			{
				for(i=0; i < pFilteringTable.num_rules; i++)
				{
					get_client_memptr(eth_client, clnt_indx)->wan_ul_fl_rule_hdl_v6[idx/2][i] = rulesPtr[i].flt_rule_hdl;
				}
				get_client_memptr(eth_client, clnt_indx)->ipv6_ul_rules_set = true;
			}
			else
			{
				IPACM_LOG(IPACM_LOG_ERR, "IP type is not expected.\n");
				goto fail;
			}
		}
	}

fail:
	free(rulesPtr);
	close(fd);
	return ret;
}

/* install UL filter rule from Q6 for all clients */
int IPACM_Lan::install_uplink_filter_rule
(
	ipacm_ext_prop* prop,
	ipa_ip_type iptype,
	uint8_t xlat_mux_id
)
{
	int ret = IPACM_SUCCESS, i=0;
#ifdef IPA_HW_FNR_STATS
	bool hw_fnr_stats_support = IPACM_Iface::ipacmcfg->hw_fnr_stats_support;
#endif //IPA_HW_FNR_STATS
	IPACM_LOG(IPACM_LOG_DEBUG, "Number Of Eth Client: (%d) flt rules\n", num_eth_client);
	for (i = 0; i < num_eth_client; i++)
		{
			if (iptype == IPA_IP_v4)
			{
				if (get_client_memptr(eth_client, i)->ipv4_ul_rules_set == false)
				{
#ifdef IPA_HW_FNR_STATS
					if (hw_fnr_stats_support)
					{
						ret = install_uplink_filter_rule_per_client_v2(prop, iptype, xlat_mux_id, get_client_memptr(eth_client, i)->mac,
							get_client_memptr(eth_client, i)->ul_cnt_idx);
						IPACM_LOG(IPACM_LOG_DEBUG, "fnr : IPA_IP_v4 xlat_mux_id: %d, modem_ul_v4_set %d, ul cnt idx = %d\n", xlat_mux_id,
								get_client_memptr(eth_client, i)->ipv4_ul_rules_set, get_client_memptr(eth_client, i)->ul_cnt_idx);
					}
					else
#endif //IPA_HW_FNR_STATS
					{
						ret = install_uplink_filter_rule_per_client(prop, iptype, xlat_mux_id, get_client_memptr(eth_client, i)->mac);
						IPACM_LOG(IPACM_LOG_DEBUG, "IPA_IP_v4 xlat_mux_id: %d, modem_ul_v4_set %d\n", xlat_mux_id, get_client_memptr(eth_client, i)->ipv4_ul_rules_set);
					}
				}
			}
			else if (iptype == IPA_IP_v6)
			{
#ifdef IPA_HW_FNR_STATS
				if (hw_fnr_stats_support)
				{
					if (num_dft_rt_v6 ==1 && get_client_memptr(eth_client, i)->ipv6_ul_rules_set == false)
					{
						ret = install_uplink_filter_rule_per_client_v2(prop, iptype, xlat_mux_id, get_client_memptr(eth_client, i)->mac,
							get_client_memptr(eth_client, i)->ul_cnt_idx);
						IPACM_LOG(IPACM_LOG_DEBUG, "IPA_IP_v6 num_dft_rt_v6 %d xlat_mux_id: %d modem_ul_v6_set: %d, ul_cnt_idx = %d\n", num_dft_rt_v6, xlat_mux_id,
							get_client_memptr(eth_client, i)->ipv6_ul_rules_set, get_client_memptr(eth_client, i)->ul_cnt_idx);
					}
				}
				else
#endif //IPA_HW_FNR_STATS
				{
					if (num_dft_rt_v6 ==1 && get_client_memptr(eth_client, i)->ipv6_ul_rules_set == false)
					{
						ret = install_uplink_filter_rule_per_client(prop, iptype, xlat_mux_id, get_client_memptr(eth_client, i)->mac);
						IPACM_LOG(IPACM_LOG_DEBUG, "IPA_IP_v6 num_dft_rt_v6 %d xlat_mux_id: %d modem_ul_v6_set: %d\n", num_dft_rt_v6, xlat_mux_id,
							get_client_memptr(eth_client, i)->ipv6_ul_rules_set);
					}
				}
			}
			else
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "ip-type: %d modem_ul_v4_set: %d, modem_ul_v6_set %d\n",
					iptype, get_client_memptr(eth_client, i)->ipv4_ul_rules_set, get_client_memptr(eth_client, i)->ipv6_ul_rules_set);

			}
		} /* end of for loop */

	return ret;
}

/* Delete UL filter rule from Q6 per client */
int IPACM_Lan::delete_uplink_filter_rule_per_client
(
	ipa_ip_type iptype,
	uint8_t *mac_addr
)
{
	int fd;
	int clnt_indx;
	int j = 0, idx = 0;

	fd = open(IPA_DEVICE_NAME, O_RDWR);
	if (0 == fd)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed opening %s.\n", IPA_DEVICE_NAME);
		return IPACM_FAILURE;
	}

	clnt_indx = get_eth_client_index(mac_addr);

	if (clnt_indx == IPACM_INVALID_INDEX)
	{
		IPACM_LOG(IPACM_LOG_WARN, "eth client not found/attached \n");
		close(fd);
		return IPACM_FAILURE;
	}

	if (get_client_memptr(eth_client, clnt_indx)->lan_stats_idx == -1)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Invalid LAN Stats idx for ethernet client:%d \n", clnt_indx);
		close(fd);
		return IPACM_FAILURE;
	}

	if (((iptype == IPA_IP_v4) && get_client_memptr(eth_client, clnt_indx)->ipv4_ul_rules_set) ||
		((iptype == IPA_IP_v6) && get_client_memptr(eth_client, clnt_indx)->ipv6_ul_rules_set))
	{
		for (j = 0; j < rx_prop->num_rx_props && j < IPA_MAX_NUM_PROPS * 2; j++)
		{
			if (iptype != rx_prop->rx[j].ip)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Not matching ip %d, rx ip type %d, continue to next rx prop %d\n",
					iptype, rx_prop->rx[j].ip, j);
				continue;
			}

			idx = j;
			IPACM_LOG(IPACM_LOG_DEBUG, "Delete rules at rx idx %d\n", idx);

#ifndef IPA_V6_UL_WL_FIREWALL_HANDLE
			if (((iptype == IPA_IP_v4) && num_wan_ul_fl_rule_v4[idx/2] > MAX_WAN_UL_FILTER_RULES) ||
				((iptype == IPA_IP_v6) && num_wan_ul_fl_rule_v6[idx/2] > MAX_WAN_UL_FILTER_RULES))
#else
			if (((iptype == IPA_IP_v4) && num_wan_ul_fl_rule_v4[idx/2] > MAX_WAN_UL_FILTER_RULES) ||
				((iptype == IPA_IP_v6) && num_wan_ul_fl_rule_v6[idx/2] > IPACM_MAX_V6_UL_WL_FIREWALL_ENTRIES))
#endif
			{
				IPACM_LOG(IPACM_LOG_ERR, "number of wan_ul_fl_rule_v4 (%d)/wan_ul_fl_rule_v6 (%d) > MAX_WAN_UL_FILTER_RULES (%d), aborting...\n",
					num_wan_ul_fl_rule_v4[idx/2],
					num_wan_ul_fl_rule_v6[idx/2],
					MAX_WAN_UL_FILTER_RULES);
#ifdef IPA_V6_UL_WL_FIREWALL_HANDLE
				IPACM_LOG(IPACM_LOG_ERR, "IPACM_MAX_V6_UL_WL_FIREWALL_ENTRIES %d\n", IPACM_MAX_V6_UL_WL_FIREWALL_ENTRIES);
#endif
				close(fd);
				return IPACM_FAILURE;
			}

			if (iptype == IPA_IP_v4)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Del (%d) num of v4 UL rules for cliend idx:%d\n", num_wan_ul_fl_rule_v4[idx/2], clnt_indx);
				if (m_filtering.DeleteFilteringHdls(get_client_memptr(eth_client, clnt_indx)->wan_ul_fl_rule_hdl_v4[idx/2],
						iptype, num_wan_ul_fl_rule_v4[idx/2]) == false)
				{
					IPACM_LOG(IPACM_LOG_ERR, "Error Deleting RuleTable(1) to Filtering, aborting...\n");
					close(fd);
					return IPACM_FAILURE;
				}
				memset(get_client_memptr(eth_client, clnt_indx)->wan_ul_fl_rule_hdl_v4[idx/2], 0, MAX_WAN_UL_FILTER_RULES * sizeof(uint32_t));
				get_client_memptr(eth_client, clnt_indx)->ipv4_ul_rules_set = false;
			}

			if (iptype == IPA_IP_v6)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Del (%d) num of v6 UL rules for cliend idx:%d\n", num_wan_ul_fl_rule_v6[idx/2], clnt_indx);
				if (m_filtering.DeleteFilteringHdls(get_client_memptr(eth_client, clnt_indx)->wan_ul_fl_rule_hdl_v6[idx/2],
						iptype, num_wan_ul_fl_rule_v6[idx/2]) == false)
				{
					IPACM_LOG(IPACM_LOG_ERR, "Error Deleting RuleTable(1) to Filtering, aborting...\n");
					close(fd);
					return IPACM_FAILURE;
				}
#ifndef IPA_V6_UL_WL_FIREWALL_HANDLE
				memset(get_client_memptr(eth_client, clnt_indx)->wan_ul_fl_rule_hdl_v6[idx/2], 0, MAX_WAN_UL_FILTER_RULES * sizeof(uint32_t));
#else
				memset(get_client_memptr(eth_client, clnt_indx)->wan_ul_fl_rule_hdl_v6[idx/2], 0, IPACM_MAX_V6_UL_WL_FIREWALL_ENTRIES * sizeof(uint32_t));
#endif
				get_client_memptr(eth_client, clnt_indx)->ipv6_ul_rules_set = false;
			}
		}
	}
	close(fd);
	return IPACM_SUCCESS;
}

/* Delete UL filter rule from Q6 for all clients */
int IPACM_Lan::delete_uplink_filter_rule
(
	ipa_ip_type iptype
)
{
	int ret = IPACM_SUCCESS, i=0;

	for (i = 0; i < num_eth_client; i++)
	{
		if (iptype == IPA_IP_v4)
		{
			if (get_client_memptr(eth_client, i)->ipv4_ul_rules_set == true)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "IPA_IP_v4 Client id: %d, modem_ul_v4_set %d\n", i, get_client_memptr(eth_client, i)->ipv4_ul_rules_set);
				ret = delete_uplink_filter_rule_per_client(iptype, get_client_memptr(eth_client, i)->mac);
			}
		}
		else if (iptype == IPA_IP_v6)
		{
			if (get_client_memptr(eth_client, i)->ipv6_ul_rules_set == true)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "IPA_IP_v6 Cliend id: %d modem_ul_v6_set: %d\n", i, get_client_memptr(eth_client, i)->ipv6_ul_rules_set);
				ret = delete_uplink_filter_rule_per_client(iptype, get_client_memptr(eth_client, i)->mac);
			}
		} else {
			ret = IPACM_FAILURE;
			IPACM_LOG(IPACM_LOG_ERR, "ip-type: %d lan_stats_idx: %d modem_ul_v4_set: %d, modem_ul_v6_set %d\n",
				iptype, get_client_memptr(eth_client, i)->lan_stats_idx, get_client_memptr(eth_client, i)->ipv4_ul_rules_set, get_client_memptr(eth_client, i)->ipv6_ul_rules_set);
		}
	} /* end of for loop */

	return ret;
}

/* Set lan client info. */
int IPACM_Lan::set_lan_client_info(struct wan_ioctl_lan_client_info *client_info)
{
	int ret = IPACM_SUCCESS;
	int fd_wwan_ioctl;

	if (client_info == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Client info NULL.\n");
		return IPACM_FAILURE;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "Client MAC %02x:%02x:%02x:%02x:%02x:%02x\n",
					 client_info->mac[0], client_info->mac[1], client_info->mac[2],
					 client_info->mac[3], client_info->mac[4], client_info->mac[5]);

	fd_wwan_ioctl = open(WWAN_QMI_IOCTL_DEVICE_NAME, O_RDWR);

	if(fd_wwan_ioctl < 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to open %s.\n",WWAN_QMI_IOCTL_DEVICE_NAME);
		return IPACM_FAILURE;
	}

	ret = ioctl(fd_wwan_ioctl, WAN_IOC_SET_LAN_CLIENT_INFO, client_info);
	if (ret != 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to set client info %p\n \n", client_info);
	}
	IPACM_LOG(IPACM_LOG_DEBUG, "Set Client info: %p\n", client_info);
	close(fd_wwan_ioctl);
	return ret;
}

/* Clear lan client info. */
int IPACM_Lan::clear_lan_client_info(struct wan_ioctl_lan_client_info *client_info)
{
	int ret = IPACM_SUCCESS;
	int fd_wwan_ioctl;

	if (client_info == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Client info NULL.\n");
		return IPACM_FAILURE;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "Client MAC %02x:%02x:%02x:%02x:%02x:%02x\n",
					 client_info->mac[0], client_info->mac[1], client_info->mac[2],
					 client_info->mac[3], client_info->mac[4], client_info->mac[5]);

	fd_wwan_ioctl = open(WWAN_QMI_IOCTL_DEVICE_NAME, O_RDWR);

	if(fd_wwan_ioctl < 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to open %s.\n",WWAN_QMI_IOCTL_DEVICE_NAME);
		return IPACM_FAILURE;
	}

	ret = ioctl(fd_wwan_ioctl, WAN_IOC_CLEAR_LAN_CLIENT_INFO, client_info);
	if (ret != 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to set client info %p\n \n", client_info);
	}
	IPACM_LOG(IPACM_LOG_DEBUG, "Set Client info: %p\n", client_info);
	close(fd_wwan_ioctl);
	return ret;
}

/* Enable per client stats. */
int IPACM_Lan::enable_per_client_stats(bool *status)
{
	int ret = IPACM_SUCCESS;
	int fd_wwan_ioctl;

	if (status == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Status is NULL.\n");
		return IPACM_FAILURE;
	}

	fd_wwan_ioctl = open(WWAN_QMI_IOCTL_DEVICE_NAME, O_RDWR);

	if(fd_wwan_ioctl < 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to open %s.\n",WWAN_QMI_IOCTL_DEVICE_NAME);
		return IPACM_FAILURE;
	}

	ret = ioctl(fd_wwan_ioctl, WAN_IOC_ENABLE_PER_CLIENT_STATS, status);
	if (ret != 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to enable per client stats %p\n \n", status);
	}
	IPACM_LOG(IPACM_LOG_DEBUG, "Enabled per client stats: %p\n", status);
	close(fd_wwan_ioctl);
	return ret;
}
#endif
int IPACM_Lan::handle_wan_down_v6(bool is_sta_mode, bool is_support_mpdn, uint16_t vid)
{
	int i = 0;
	bool vid_present = false;

	IPACM_LOG(IPACM_LOG_DEBUG, "Received handle_wan_down_v6 is_sta_mode %d, is_support_mpdn %d, ipa_if_cate  %d \n",is_sta_mode,is_support_mpdn,ipa_if_cate);
	if (rx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Rx prop is NULL, return\n");
		return IPACM_SUCCESS;
	}

#ifdef FEATURE_VLAN_MPDN
	/* prefixes list updated, install rules accordingly */
	if (is_support_mpdn == true)
	{
		modify_ipv6_prefix_flt_rule();
		if(ipa_if_cate == ODU_IF && strncmp(dev_name, ETH_INTF, sizeof(dev_name)) == 0 &&
			num_wan_prefix_rules == 0)
		{
			IPACM_Iface::odu_subnet_fl_rule_hdl[IPA_IP_v6] = 0;
		}
	}
	else
	{
		delete_ipv6_prefix_flt_rule(); /* the only case is for wlan */
	}
#else
	delete_ipv6_prefix_flt_rule();
#endif
	memset(ipv6_prefix, 0, sizeof(ipv6_prefix));
#ifdef FEATURE_IPV6_NAT
	if(IPACM_Iface::ipacmcfg->ipv6_nat_enable)
		delete_ipv6_nat_ula_prefix_flt_rule();
#endif
	if(is_sta_mode == false)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "Deletion of LTE BH v6 rule\n");
		if(del_ul_flt_rules(IPA_IP_v6))
			return IPACM_FAILURE;

		if(notify_flt_removed(IPACM_Iface::ipacmcfg->GetQmapId()))
			return IPACM_FAILURE;
	}
	else
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "STA mode - Wan_down(V6) for vlan Id: %d\n", vid);
		for(i = 0; i < IPA_MAX_NUM_OFFLOAD_VLANS; i++)
		{
			if((vid == 0) || (vlan_sta_info[i].vlan_id == vid))
			{
				if (vlan_sta_info[i].v6_flt_hdl != 0)
				{
					handle_lan_client_reset_rt(IPA_IP_v6, vlan_sta_info[i].vlan_id);
					if (m_filtering.DeleteFilteringHdls(&vlan_sta_info[i].v6_flt_hdl, IPA_IP_v6, 1) == false)
					{
						IPACM_LOG(IPACM_LOG_ERR, "Error Deleting RuleTable(1) to Filtering, aborting...\n");
						return IPACM_FAILURE;
					}
					IPACM_Iface::ipacmcfg->decreaseFltRuleCount(rx_prop->rx[0].src_pipe, IPA_IP_v6, 1);
					vlan_sta_info[i].v6_flt_hdl = 0;
					if (vlan_sta_info[i].v4_flt_hdl == 0)
						vlan_sta_info[i].vlan_id = 0;
					vid_present = true;
				}
			}
		}

		/* In case if VLAN_PDN_UP with STA backahul not done for
		VLAN due to STA header not created, we still need to clean
		route rules for that vlan client which is installed during neighbor handling */
		if(!vid_present && vid > 0)
		{
			/* STA case reset vlan client ipv6 rt-rules */
			handle_lan_client_reset_rt(IPA_IP_v6, vid);
			IPACM_LOG(IPACM_LOG_DEBUG, "STA BH v6 client RT rules has been deleted successfully.\n");
		}

		IPACM_LOG(IPACM_LOG_DEBUG, "STA BH v6 rules has been deleted successfully.\n");
	}
	IPACM_LOG(IPACM_LOG_INFO, "BH v6 rules has been deleted successfully sta_mode:%d.\n",is_sta_mode);
	return IPACM_SUCCESS;
}

int IPACM_Lan::reset_to_dummy_flt_rule(ipa_ip_type iptype, uint32_t rule_hdl)
{
	int len, res = IPACM_SUCCESS;
	struct ipa_flt_rule_mdfy flt_rule;
	struct ipa_ioc_mdfy_flt_rule* pFilteringTable;

	IPACM_LOG(IPACM_LOG_DEBUG, "Reset flt rule to dummy, IP type: %d, hdl: %d\n", iptype, rule_hdl);
	len = sizeof(struct ipa_ioc_mdfy_flt_rule) + sizeof(struct ipa_flt_rule_mdfy);
	pFilteringTable = (struct ipa_ioc_mdfy_flt_rule*)malloc(len);

	if (pFilteringTable == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Error allocate flt rule memory...\n");
		return IPACM_FAILURE;
	}
	memset(pFilteringTable, 0, len);

	pFilteringTable->commit = 1;
	pFilteringTable->ip = iptype;
	pFilteringTable->num_rules = 1;

	memset(&flt_rule, 0, sizeof(struct ipa_flt_rule_mdfy));
	flt_rule.status = -1;
	flt_rule.rule_hdl = rule_hdl;

	flt_rule.rule.retain_hdr = 0;
	flt_rule.rule.action = IPA_PASS_TO_EXCEPTION;

	if(iptype == IPA_IP_v4)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "Reset IPv4 flt rule to dummy\n");

		flt_rule.rule.attrib.attrib_mask = IPA_FLT_SRC_ADDR | IPA_FLT_DST_ADDR;
		flt_rule.rule.attrib.u.v4.dst_addr = ~0;
		flt_rule.rule.attrib.u.v4.dst_addr_mask = ~0;
		flt_rule.rule.attrib.u.v4.src_addr = ~0;
		flt_rule.rule.attrib.u.v4.src_addr_mask = ~0;

		memcpy(&(pFilteringTable->rules[0]), &flt_rule, sizeof(struct ipa_flt_rule_mdfy));
		if (false == m_filtering.ModifyFilteringRule(pFilteringTable))
		{
			IPACM_LOG(IPACM_LOG_ERR, "Error modifying filtering rule.\n");
			res = IPACM_FAILURE;
			goto fail;
		}
		else
		{
			IPACM_LOG(IPACM_LOG_INFO, "Flt rule reset to dummy, hdl: 0x%x, status: %d\n", pFilteringTable->rules[0].rule_hdl,
						pFilteringTable->rules[0].status);
		}
	}
	else if(iptype == IPA_IP_v6)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "Reset IPv6 flt rule to dummy\n");

		flt_rule.rule.attrib.attrib_mask = IPA_FLT_SRC_ADDR | IPA_FLT_DST_ADDR;
		flt_rule.rule.attrib.u.v6.src_addr[0] = ~0;
		flt_rule.rule.attrib.u.v6.src_addr[1] = ~0;
		flt_rule.rule.attrib.u.v6.src_addr[2] = ~0;
		flt_rule.rule.attrib.u.v6.src_addr[3] = ~0;
		flt_rule.rule.attrib.u.v6.src_addr_mask[0] = ~0;
		flt_rule.rule.attrib.u.v6.src_addr_mask[1] = ~0;
		flt_rule.rule.attrib.u.v6.src_addr_mask[2] = ~0;
		flt_rule.rule.attrib.u.v6.src_addr_mask[3] = ~0;
		flt_rule.rule.attrib.u.v6.dst_addr[0] = ~0;
		flt_rule.rule.attrib.u.v6.dst_addr[1] = ~0;
		flt_rule.rule.attrib.u.v6.dst_addr[2] = ~0;
		flt_rule.rule.attrib.u.v6.dst_addr[3] = ~0;
		flt_rule.rule.attrib.u.v6.dst_addr_mask[0] = ~0;
		flt_rule.rule.attrib.u.v6.dst_addr_mask[1] = ~0;
		flt_rule.rule.attrib.u.v6.dst_addr_mask[2] = ~0;
		flt_rule.rule.attrib.u.v6.dst_addr_mask[3] = ~0;


		memcpy(&(pFilteringTable->rules[0]), &flt_rule, sizeof(struct ipa_flt_rule_mdfy));
		if (false == m_filtering.ModifyFilteringRule(pFilteringTable))
		{
			IPACM_LOG(IPACM_LOG_ERR, "Error modifying filtering rule.\n");
			res = IPACM_FAILURE;
			goto fail;
		}
		else
		{
			IPACM_LOG(IPACM_LOG_INFO, "Flt rule reset to dummy, hdl: 0x%x, status: %d\n", pFilteringTable->rules[0].rule_hdl,
						pFilteringTable->rules[0].status);
		}
	}
	else
	{
		IPACM_LOG(IPACM_LOG_ERR, "IP type is not expected.\n");
		res = IPACM_FAILURE;
		goto fail;
	}

fail:
	free(pFilteringTable);
	return res;
}

void IPACM_Lan::post_del_self_evt()
{
	ipacm_cmd_q_data evt;
	ipacm_event_data_fid* fid;
	fid = (ipacm_event_data_fid*)malloc(sizeof(ipacm_event_data_fid));
	if(fid == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate fid memory.\n");
		return;
	}
	memset(fid, 0, sizeof(ipacm_event_data_fid));
	memset(&evt, 0, sizeof(ipacm_cmd_q_data));

	strlcpy(fid->iface_name, get_is_mlo_link() ? get_mlo_link_name() : dev_name, sizeof(fid->iface_name));
	fid->if_index = ipa_if_num;

	evt.evt_data = (void*)fid;
	evt.event = IPA_LAN_DELETE_SELF;

	IPACM_LOG(IPACM_LOG_INFO, "Posting event IPA_LAN_DELETE_SELF\n");
	IPACM_EvtDispatcher::PostEvt(&evt);

	if (rx_prop != NULL)
	{
		if(IPACM_Iface::ipacmcfg->GetIPAVer() >= IPA_HW_None &&
			IPACM_Iface::ipacmcfg->GetIPAVer() < IPA_HW_v4_0)
		{
			/* Delete corresponding ipa_rm_resource_name of RX-endpoint after delete all IPV4V6 FT-rule */
			IPACM_LOG(IPACM_LOG_DEBUG, "dev %s add producer dependency\n", dev_name);
			IPACM_LOG(IPACM_LOG_DEBUG, "depend Got pipe %d rm index : %d \n", rx_prop->rx[0].src_pipe,
				IPACM_Iface::ipacmcfg->ipa_client_rm_map_tbl[rx_prop->rx[0].src_pipe]);
			IPACM_Iface::ipacmcfg->DelRmDepend(IPACM_Iface::ipacmcfg->ipa_client_rm_map_tbl[rx_prop->rx[0].src_pipe]);
		}
#ifndef FEATURE_ETH_BRIDGE_LE
		free(rx_prop);
		rx_prop = NULL;
#endif
	}

#ifndef FEATURE_ETH_BRIDGE_LE
	if (tx_prop != NULL)
	{
		free(tx_prop);
		tx_prop = NULL;
	}

	if (iface_query != NULL)
	{
		free(iface_query);
		iface_query = NULL;
	}
#endif

}

/*handle reset usb-client rt-rules */
int IPACM_Lan::handle_lan_client_reset_rt(ipa_ip_type iptype, uint16_t vlan_id)
{
	int i, j, res = IPACM_SUCCESS;

	/* clean eth-client routing rules */
	IPACM_LOG(IPACM_LOG_INFO, "left %d eth clients need to be deleted \n \n", num_eth_client);
	for (i = 0; i < num_eth_client; i++)
	{
		if(vlan_id && get_client_memptr(eth_client, i)->vlan_id == vlan_id)
		{
			res = delete_eth_rtrules(i, iptype);
		}
		else if (vlan_id == 0)
		{
			res = delete_eth_rtrules(i, iptype);
		}
		if (res != IPACM_SUCCESS)
		{
			IPACM_LOG(IPACM_LOG_INFO, "Failed to delete old iptype(%d) rules.\n", iptype);
			return res;
		}
		/* Delete QOS rules. */
		if (IPACM_Iface::ipacmcfg->ipacm_qos_enable)
			delete_client_qos_rule(get_client_memptr(eth_client, i)->mac,
				vlan_id, iptype, NULL);
	} /* end of for loop */

	/* Reset ip-address */
	for (i = 0; i < num_eth_client; i++)
	{
		if(vlan_id == 0)
		{
			if(iptype == IPA_IP_v4)
			{
				get_client_memptr(eth_client, i)->ipv4_set = false;
			}
			else
			{
				for (j = 0; j < get_client_memptr(eth_client, i)->ipv6_set; ++j)
				{
					CtList->HandleNeighIpAddrDelEvt_v6(Ipv6IpAddress(get_client_memptr(eth_client, i)->v6_addr[j], false));
				}
				get_client_memptr(eth_client, i)->ipv6_set = 0;
				memset(get_client_memptr(eth_client, i)->client_backhaul_prefix, 0, 2 * sizeof(uint32_t));
				memset(get_client_memptr(eth_client, i)->v6_addr, 0, IPV6_NUM_ADDR * 4 * sizeof(uint32_t));
			}
		}
		else if(get_client_memptr(eth_client, i)->vlan_id == vlan_id)
		{
			if(iptype == IPA_IP_v4)
			{
				get_client_memptr(eth_client, i)->ipv4_set = false;
			}
			else
			{
				for (j = 0; j < get_client_memptr(eth_client, i)->ipv6_set; ++j)
				{
					CtList->HandleNeighIpAddrDelEvt_v6(Ipv6IpAddress(get_client_memptr(eth_client, i)->v6_addr[j], false));
				}
				get_client_memptr(eth_client, i)->ipv6_set = 0;
				memset(get_client_memptr(eth_client, i)->client_backhaul_prefix, 0, 2 * sizeof(uint32_t));
				memset(get_client_memptr(eth_client, i)->v6_addr, 0, IPV6_NUM_ADDR * 4 * sizeof(uint32_t));
			}
		}
	} /* end of for loop */
	return res;
}

int IPACM_Lan::install_ipv4_icmp_flt_rule()
{
	int ret = IPACM_SUCCESS;
	struct ipa_ioc_add_flt_rule_v2 *flt_rule = NULL;
	struct ipa_flt_rule_add_v2 *flt_rule_entry = NULL;
	int j = 0, idx = 0;

	if (rx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "rx/tx properties empty...exit\n");
		return IPACM_FAILURE;
	}

	for (j = 0; j < rx_prop->num_rx_props / 2 && j < IPA_MAX_NUM_PROPS; j++)
	{
		idx = j * 2;
		flt_rule = (struct ipa_ioc_add_flt_rule_v2 *)calloc(1,
			sizeof(struct ipa_ioc_add_flt_rule_v2));
		if (!flt_rule)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Error Locate ipa_ioc_add_flt_rule_v2 memory...\n");
			return IPACM_FAILURE;
		}
		flt_rule_entry = (struct ipa_flt_rule_add_v2 *)calloc(1, sizeof(struct ipa_flt_rule_add_v2));
		if (!flt_rule_entry)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate ipa_flt_rule_add_v2 memory...\n");
			free(flt_rule);
			return IPACM_FAILURE;
		}
		flt_rule->rules = (uint64_t)flt_rule_entry;

		flt_rule->commit = 1;
		flt_rule->ep = rx_prop->rx[idx].src_pipe;
		flt_rule->global = false;
		flt_rule->ip = IPA_IP_v4;
		flt_rule->num_rules = 1;
		flt_rule->flt_rule_size = sizeof(struct ipa_flt_rule_add_v2);

		flt_rule_entry->rule.retain_hdr = 1;
		flt_rule_entry->rule.to_uc = 0;
		flt_rule_entry->rule.eq_attrib_type = 0;
		flt_rule_entry->at_rear = true;
		flt_rule_entry->flt_rule_hdl = -1;
		flt_rule_entry->status = -1;
		flt_rule_entry->rule.action = IPA_PASS_TO_EXCEPTION;
#ifdef FEATURE_IPA_V3
		flt_rule_entry->rule.hashable = true;
#endif
		flt_rule_entry->rule.close_aggr_irq_mod = true;
		memcpy(&flt_rule_entry->rule.attrib, &rx_prop->rx[idx].attrib, sizeof(flt_rule_entry->rule.attrib));

		flt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_PROTOCOL;
		flt_rule_entry->rule.attrib.u.v4.protocol = (uint8_t)IPACM_FIREWALL_IPPROTO_ICMP;

		if (m_filtering.addRules(flt_rule) == false)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Error Adding Filtering rule, aborting...\n");
			ret = IPACM_FAILURE;
		}
		else
		{
			IPACM_Iface::ipacmcfg->increaseFltRuleCount(rx_prop->rx[idx].src_pipe, IPA_IP_v4, 1);
			ipv4_icmp_flt_rule_hdl[j][0] = flt_rule_entry->flt_rule_hdl;
			IPACM_LOG(IPACM_LOG_INFO, "IPv4 icmp filter rule HDL:0x%x\n", ipv4_icmp_flt_rule_hdl[j][0]);
		}
		free(flt_rule_entry);
		free(flt_rule);
	}

	return ret;
}

int IPACM_Lan::install_ipv6_icmp_flt_rule()
{
	int ret = IPACM_SUCCESS;
	struct ipa_ioc_add_flt_rule_v2 *flt_rule;
	struct ipa_flt_rule_add_v2 *flt_rule_entry;
	int j = 0, idx = 0;

	if (rx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "rx/tx properties empty...exit\n");
		return IPACM_FAILURE;
	}

	for (j = 0; j < rx_prop->num_rx_props / 2 && j < IPA_MAX_NUM_PROPS; j++)
	{
		idx = j * 2;
		flt_rule = (struct ipa_ioc_add_flt_rule_v2 *)calloc(1, sizeof(struct ipa_ioc_add_flt_rule_v2));
		if (!flt_rule)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Error Locate ipa_ioc_add_flt_rule_v2 memory...\n");
			return IPACM_FAILURE;
		}
		flt_rule_entry = (struct ipa_flt_rule_add_v2 *)calloc(1, sizeof(struct ipa_flt_rule_add_v2));
		if (!flt_rule_entry)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate ipa_flt_rule_add_v2 memory...\n");
			free(flt_rule);
			return IPACM_FAILURE;
		}
		flt_rule->rules = (uint64_t)flt_rule_entry;

		flt_rule->commit = 1;
		flt_rule->ep = rx_prop->rx[idx].src_pipe;
		flt_rule->global = false;
		flt_rule->ip = IPA_IP_v6;
		flt_rule->num_rules = 1;
		flt_rule->flt_rule_size = sizeof(struct ipa_flt_rule_add_v2);

		flt_rule_entry->rule.retain_hdr = 1;
		flt_rule_entry->rule.to_uc = 0;
		flt_rule_entry->rule.eq_attrib_type = 0;
		flt_rule_entry->at_rear = true;
		flt_rule_entry->flt_rule_hdl = -1;
		flt_rule_entry->status = -1;
		flt_rule_entry->rule.action = IPA_PASS_TO_EXCEPTION;
#ifdef FEATURE_IPA_V3
		flt_rule_entry->rule.hashable = false;
#endif
		flt_rule_entry->rule.close_aggr_irq_mod = true;
		memcpy(&flt_rule_entry->rule.attrib, &rx_prop->rx[idx].attrib, sizeof(flt_rule_entry->rule.attrib));

		flt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_NEXT_HDR;
		flt_rule_entry->rule.attrib.u.v6.next_hdr = (uint8_t)IPACM_FIREWALL_IPPROTO_ICMP6;

		if (m_filtering.addRules(flt_rule) == false)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Error Adding Filtering rule, aborting...\n");
			ret = IPACM_FAILURE;
		}
		else
		{
			IPACM_Iface::ipacmcfg->increaseFltRuleCount(rx_prop->rx[idx].src_pipe, IPA_IP_v6, 1);
			ipv6_icmp_flt_rule_hdl[j][0] = flt_rule_entry->flt_rule_hdl;
			IPACM_LOG(IPACM_LOG_INFO, "IPv6 icmp filter rule HDL:0x%x\n", ipv6_icmp_flt_rule_hdl[j][0]);
		}
		free(flt_rule_entry);
		free(flt_rule);
	}

	return ret;
}

#ifdef FEATURE_L2TP
int IPACM_Lan::install_l2tp_inner_private_subnet_flt_rule()
{
	int i;
	ipa_ioc_add_flt_rule *m_pFilteringTable;
	ipa_flt_rule_add *flt_rule_entry;

	if(rx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "No rx properties registered for iface %s\n", dev_name);
		return IPACM_SUCCESS;
	}

	m_pFilteringTable = (struct ipa_ioc_add_flt_rule *)
		 calloc(1, sizeof(struct ipa_ioc_add_flt_rule) +
			(IPACM_Iface::ipacmcfg->ipa_num_private_subnet) * sizeof(struct ipa_flt_rule_add));
	if(!m_pFilteringTable)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate memory.\n");
		return IPACM_FAILURE;
	}
	m_pFilteringTable->commit = 1;
	m_pFilteringTable->ep = rx_prop->rx[0].src_pipe;
	m_pFilteringTable->global = false;
	m_pFilteringTable->ip = IPA_IP_v6;
	m_pFilteringTable->num_rules = (uint8_t)IPACM_Iface::ipacmcfg->ipa_num_private_subnet;

	for(i = 0; i < (IPACM_Iface::ipacmcfg->ipa_num_private_subnet); i++)
	{
		flt_rule_entry = &m_pFilteringTable->rules[i];
		flt_rule_entry->at_rear = true;
		flt_rule_entry->rule.retain_hdr = 1;
		flt_rule_entry->flt_rule_hdl = -1;
		flt_rule_entry->status = -1;
		flt_rule_entry->rule.action = IPA_PASS_TO_EXCEPTION;

		memcpy(&flt_rule_entry->rule.attrib, &rx_prop->rx[1].attrib,
			sizeof(flt_rule_entry->rule.attrib));
		flt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_NEXT_HDR;
		flt_rule_entry->rule.attrib.u.v6.next_hdr = 0x73;
		flt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_L2TP_INNER_IP_TYPE;
		flt_rule_entry->rule.attrib.type = 0x40;
		flt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_L2TP_INNER_IPV4_DST_ADDR;
		flt_rule_entry->rule.attrib.u.v4.dst_addr_mask = IPACM_Iface::ipacmcfg->private_subnet_table[i].subnet_mask;
		flt_rule_entry->rule.attrib.u.v4.dst_addr = IPACM_Iface::ipacmcfg->private_subnet_table[i].subnet_addr;
	}

	if(false == m_filtering.AddFilteringRule(m_pFilteringTable))
	{
		IPACM_LOG(IPACM_LOG_ERR, "Error Adding Filtering, aborting...\n");
		free(m_pFilteringTable);
		return IPACM_FAILURE;
	}
	IPACM_Iface::ipacmcfg->increaseFltRuleCount(rx_prop->rx[0].src_pipe, IPA_IP_v6, IPACM_Iface::ipacmcfg->ipa_num_private_subnet);

	/* copy filter rule hdls */
	for (i = 0; i < IPACM_Iface::ipacmcfg->ipa_num_private_subnet; i++)
	{
		l2tp_inner_private_subnet_flt_rule_hdl[i] = m_pFilteringTable->rules[i].flt_rule_hdl;
	}
	free(m_pFilteringTable);
	return IPACM_SUCCESS;
}
#endif

int IPACM_Lan::modify_private_subnet()
{
	int i = 0, len, res = IPACM_SUCCESS, j = 0, idx = 0;
	struct ipa_flt_rule_add flt_rule;
	struct ipa_ioc_add_flt_rule_after* pFilteringTable = NULL;
	int mtu_rule_cnt = 0;
	int subnet_rule_cnt = 0;
	uint16_t mtu[IPA_MAX_MTU_ENTRIES] = { };
	uint16_t vid[IPA_MAX_MTU_ENTRIES] = { };
	int mtu_rule_idx = 0;

	if(ip_type == IPA_IP_v6)
	{
		IPACM_LOG(IPACM_LOG_ERR, "inconsistent iptype. iptype = %d\n", ip_type);
		return IPACM_FAILURE;
	}

	for (j = 0; j < rx_prop->num_rx_props / 2 && j < IPA_MAX_NUM_PROPS; j++)
	{
		idx = j * 2;
		IPACM_LOG(IPACM_LOG_DEBUG, "Install rules at idx %d\n", idx);
		mtu_rule_cnt = i = 0;
		mtu_rule_idx = IPACM_Iface::ipacmcfg->ipa_num_private_subnet;

		if (num_wan_subnet_rules[j] > 0)
		{
			if(m_filtering.DeleteFilteringHdls(private_fl_rule_hdl[j], IPA_IP_v4, num_wan_subnet_rules[j]) == false)
			{
				IPACM_LOG(IPACM_LOG_ERR, "Error deleting private subnet IPv4 flt rules.\n");
				res = IPACM_FAILURE;
				goto fail;
			}
			memset(private_fl_rule_hdl[j], 0, num_wan_subnet_rules[j] * sizeof(uint32_t));
			IPACM_Iface::ipacmcfg->decreaseFltRuleCount(rx_prop->rx[idx].src_pipe, IPA_IP_v4, num_wan_subnet_rules[j]);
			memset(private_fl_rule_hdl[j], 0, (IPA_MAX_PRIVATE_SUBNET_ENTRIES + IPA_MAX_MTU_ENTRIES) * sizeof(uint32_t));
			num_wan_subnet_rules[j] = 0;
		}

		if (IPACM_Iface::ipacmcfg->ipa_num_private_subnet == 0)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "no need configure subnet rules \n");
			return IPACM_SUCCESS;
		}

		if (dft_v4fl_rule_hdl[j][0] == 0)
		{
			IPACM_LOG(IPACM_LOG_ERR, "install v4 default rules first.Subnet + MTU rule will be installed later\n");
			return IPACM_FAILURE;
		}

		/* for single PDN case, only add MTU rule for first subnet */
		if(IPACM_Wan::isWanUP(ipa_if_num) && !IPACM_Iface::ipacmcfg->iface_in_vlan_mode(dev_name))
		{
			/* first subnet is reserved for default PDN */
			mtu[0] = IPACM_Wan::queryMTU(ipa_if_num, IPA_IP_v4);
			IPACM_LOG(IPACM_LOG_DEBUG, "defaut PDN mtu = %d\n", mtu[0]);

			/*
			 * for XLAT scenarios, need to -20 to account for
			 * the v4->v6 translation that will add 20 bytes
			 */
			if(IPACM_Wan::is_xlat_by_vid(0))
			{
				mtu[0] = mtu[0] - IPV4_HEADER_SIZE;
			}

			if(mtu[i] < DEFAULT_MTU_SIZE)
				mtu_rule_cnt++;
			else
				IPACM_LOG(IPACM_LOG_DEBUG, "Mtu size is unchanged. No need to install mtu rule for above subnet\n");
		}

#ifdef FEATURE_VLAN_MPDN
		/* for MPDN case, need to query VLAN and mtus */
		if(IPACM_Iface::ipacmcfg->ipacm_mpdn_enable)
		{
			if(IPACM_Iface::ipacmcfg->iface_in_vlan_mode(dev_name) && IPACM_Wan::isVlanWanUP())
			{
				for(i = mtu_rule_cnt; i < IPACM_Iface::ipacmcfg->ipa_num_private_subnet; i++)
				{
					vid[i] = IPACM_Iface::ipacmcfg->get_bridge_vlan_mapping_from_subnet(
						IPACM_Iface::ipacmcfg->private_subnet_table[i].subnet_addr);

					if (!vid[i])
						mtu[i] = DEFAULT_MTU_SIZE;
					else
					{
						IPACM_Wan::GetMTUByVid(&mtu[i], vid[i], IPA_IP_v4);
						/*
						 * for XLAT scenarios, need to -20 to account for
						 * the v4->v6 translation that will add 20 bytes
						 */
						if(IPACM_Wan::is_xlat_by_vid(vid[i]))
						{
							mtu[i] = mtu[i] - IPV4_HEADER_SIZE;
						}
					}

					IPACM_LOG(IPACM_LOG_DEBUG, "mtu = %d for subnet %d\n", mtu[i], i);
					if(mtu[i] < DEFAULT_MTU_SIZE)
						mtu_rule_cnt++;
					else
						IPACM_LOG(IPACM_LOG_DEBUG, "Mtu size is unchanged. No need to install mtu rule for above subnet\n");
				}
				IPACM_LOG(IPACM_LOG_DEBUG, "total %d MTU rules are needed\n", mtu_rule_cnt);
			}
#endif

			for(i = 0; i < (IPACM_Iface::ipacmcfg->ipa_num_private_subnet); i++)
			{
				if(!IPACM_Iface::ipacmcfg->private_subnet_table[i].isCollisionSubnet)
					subnet_rule_cnt++;
			}

			mtu_rule_idx = subnet_rule_cnt;
			if(subnet_rule_cnt + mtu_rule_cnt == 0)
				goto fail;
			len = sizeof(struct ipa_ioc_add_flt_rule_after) + (subnet_rule_cnt + mtu_rule_cnt) * sizeof(struct ipa_flt_rule_add);
			pFilteringTable = (struct ipa_ioc_add_flt_rule_after*)malloc(len);
			if(!pFilteringTable)
			{
				IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate ipa_ioc_add_flt_rule_after memory...\n");
				return IPACM_FAILURE;
			}
			memset(pFilteringTable, 0, len);

			pFilteringTable->commit = 1;
			pFilteringTable->ip = IPA_IP_v4;
			pFilteringTable->num_rules = num_wan_subnet_rules[j] = subnet_rule_cnt + mtu_rule_cnt;
			pFilteringTable->ep = rx_prop->rx[idx].src_pipe;
			pFilteringTable->add_after_hdl = mtu_flt_rule_offset[j][IPA_IP_v4];

			/* Make LAN-traffic always go A5, use default IPA-RT table */
			if(false == m_routing.GetRoutingTable(&IPACM_Iface::ipacmcfg->rt_tbl_default_v4))
			{
				IPACM_LOG(IPACM_LOG_ERR, "Failed to get routing table handle.\n");
				res = IPACM_FAILURE;
				goto fail;
			}

			memset(&flt_rule, 0, sizeof(struct ipa_flt_rule_add));
			flt_rule.status = -1;
			flt_rule.at_rear = 1;

			flt_rule.rule.retain_hdr = 1;
			flt_rule.rule.to_uc = 0;
			flt_rule.rule.action = IPA_PASS_TO_ROUTING;
			flt_rule.rule.eq_attrib_type = 0;
			IPACM_LOG(IPACM_LOG_DEBUG, "Private filter rule use table: %s\n", IPACM_Iface::ipacmcfg->rt_tbl_default_v4.name);

		int rule_idx_to_copy = 0;
		for(i = 0; i < (IPACM_Iface::ipacmcfg->ipa_num_private_subnet); i++)
		{
			/* Don't install private subnet rule for the bridge during collision case */
			if(!IPACM_Iface::ipacmcfg->private_subnet_table[i].isCollisionSubnet)
			{
				/* add private subnet rule for ipv4 */
				if (ipa_if_cate == ODU_IF && IPACM_Iface::ipacmcfg->ipacm_l2tp_enable)
				{
					flt_rule.rule.action = IPA_PASS_TO_EXCEPTION;
				}
				else
				{
					flt_rule.rule.action = IPA_PASS_TO_ROUTING;
					flt_rule.rule.rt_tbl_hdl = IPACM_Iface::ipacmcfg->rt_tbl_default_v4.hdl;
				}
				flt_rule.rule.eq_attrib_type = 0;
				memcpy(&flt_rule.rule.attrib, &rx_prop->rx[idx].attrib, sizeof(flt_rule.rule.attrib));
				flt_rule.rule.attrib.attrib_mask |= IPA_FLT_DST_ADDR;
				flt_rule.rule.attrib.u.v4.dst_addr_mask = IPACM_Iface::ipacmcfg->private_subnet_table[i].subnet_mask;
				flt_rule.rule.attrib.u.v4.dst_addr = IPACM_Iface::ipacmcfg->private_subnet_table[i].subnet_addr;
				memcpy(&(pFilteringTable->rules[rule_idx_to_copy++]), &flt_rule, sizeof(struct ipa_flt_rule_add));
				IPACM_LOG(IPACM_LOG_DEBUG, " IPACM private subnet_addr as: 0x%x entry(%d)\n", flt_rule.rule.attrib.u.v4.dst_addr, i);
			}

			/* add corresponding MTU rule for ipv4 */
			if (mtu[i] > 0 && mtu[i] < DEFAULT_MTU_SIZE)
			{
				memcpy(&flt_rule.rule.attrib, &rx_prop->rx[idx].attrib, sizeof(flt_rule.rule.attrib));

				if (!vid[i] || IPACM_Iface::ipacmcfg->is_dummy_VID(vid[i]))
				{
					flt_rule.rule.attrib.u.v4.src_addr_mask = IPACM_Iface::ipacmcfg->private_subnet_table[i].subnet_mask;
					flt_rule.rule.attrib.u.v4.src_addr = IPACM_Iface::ipacmcfg->private_subnet_table[i].subnet_addr;
					flt_rule.rule.attrib.attrib_mask |= IPA_FLT_SRC_ADDR;
				}
				else
				{
					flt_rule.rule.attrib.attrib_mask |= IPA_FLT_VLAN_ID;
					flt_rule.rule.attrib.vlan_id = vid[i];
				}

				if (construct_mtu_rule(&flt_rule.rule, IPA_IP_v4, mtu[i]))
					IPACM_LOG(IPACM_LOG_ERR, "Failed to modify MTU filtering rule.\n");
				memcpy(&(pFilteringTable->rules[mtu_rule_idx++]), &flt_rule, sizeof(struct ipa_flt_rule_add));
				IPACM_LOG(IPACM_LOG_DEBUG, "Succesfully constructed v4 MTU rule for vlan id %d\n", vid[i]);
			}
		}

		if(false == m_filtering.AddFilteringRuleAfter(pFilteringTable))
		{
			IPACM_LOG(IPACM_LOG_ERR, "Failed to modify private subnet filtering rules.\n");
			res = IPACM_FAILURE;
			goto fail;
		}
		IPACM_Iface::ipacmcfg->increaseFltRuleCount(rx_prop->rx[idx].src_pipe, IPA_IP_v4, num_wan_subnet_rules[j]);

		/* save the rule hdls */
		for (i = 0; i < num_wan_subnet_rules[j]; i++)
		{
			private_fl_rule_hdl[j][i] = pFilteringTable->rules[i].flt_rule_hdl;
			IPACM_LOG(IPACM_LOG_DEBUG, "Adding filter hdl:(0x%x)\n", private_fl_rule_hdl[i]);
		}

		if(ipa_if_cate == ODU_IF && strncmp(dev_name, ETH_INTF, sizeof(dev_name)) == 0 &&
			num_wan_subnet_rules[j] > 0)
		{
			IPACM_Iface::odu_subnet_fl_rule_hdl[IPA_IP_v4] = private_fl_rule_hdl[j][num_wan_subnet_rules[j] - 1];
		}

		if(pFilteringTable != NULL)
		{
			free(pFilteringTable);
			pFilteringTable = NULL;
		}
	}
	}
fail:
	if(pFilteringTable != NULL)
	{
		free(pFilteringTable);
	}
	return res;
}

int IPACM_Lan::handle_private_subnet_android(ipa_ip_type iptype)
{
	if (rx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "No rx properties registered for iface %s\n", dev_name);
		return IPACM_SUCCESS;
	}

	if(iptype == IPA_IP_v6)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "There is no ipv6 dummy filter rules needed for iface %s\n", dev_name);
		return 0;
	}
	else
	{
		return modify_private_subnet();
	}

	return IPACM_FAILURE;
}

#ifdef FEATURE_VLAN_MPDN
int IPACM_Lan::modify_ipv6_prefix_flt_rule()
{
	int i, len, res = IPACM_SUCCESS, j = 0, idx = 0;
	struct ipa_flt_rule_add flt_rule;
	struct ipa_ioc_add_flt_rule_after* pFilteringTable = NULL;
	int mtu_rule_cnt = 0;
	uint16_t mtu[IPA_MAX_MTU_ENTRIES] = { };
	uint16_t vid[IPA_MAX_MTU_ENTRIES] = { };
	int mtu_rule_idx = IPACM_Iface::ipacmcfg->num_ipv6_prefixes +
						IPACM_Iface::ipacmcfg->num_no_offload_ipv6_prefix;
	if(rx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "no rx props\n");
		return IPACM_FAILURE;
	}

	for (j = 0; j < rx_prop->num_rx_props / 2 && j < IPA_MAX_NUM_PROPS; j++)
	{

		idx = j * 2;
		mtu_rule_cnt = i = 0;
		mtu_rule_idx = IPACM_Iface::ipacmcfg->num_ipv6_prefixes +
						IPACM_Iface::ipacmcfg->num_no_offload_ipv6_prefix;
		IPACM_LOG(IPACM_LOG_DEBUG, "Install rules at idx %d\n", idx);

		if (ip_type == IPA_IP_v4)
		{
			IPACM_LOG(IPACM_LOG_ERR, "inconsistent iptype. iptype = %d\n", ip_type);
			return IPACM_FAILURE;
		}


		if (dft_v6fl_rule_hdl[j][0] == 0)
		{
			IPACM_LOG(IPACM_LOG_ERR, "install v6 default rules first.Prefix + MTU rule will be installed later\n");
			return IPACM_FAILURE;
		}

		IPACM_LOG(IPACM_LOG_DEBUG, "modifying offload prefixes, num %d\n", IPACM_Iface::ipacmcfg->num_ipv6_prefixes);
		IPACM_LOG(IPACM_LOG_DEBUG, "modifying no offload prefixes, num %d\n", IPACM_Iface::ipacmcfg->num_no_offload_ipv6_prefix);

		if (num_wan_prefix_rules[j] > 0)
		{
			if (m_filtering.DeleteFilteringHdls(ipv6_prefix_flt_rule_hdl[j], IPA_IP_v6,
												num_wan_prefix_rules[j]) == false)
			{
				IPACM_LOG(IPACM_LOG_ERR, "Error Deleting ipv6 prefix Filtering, aborting...\n");
				res = IPACM_FAILURE;
				goto fail;
			}
			for (i = 0; i < num_wan_prefix_rules[j]; i++)
				ipv6_prefix_flt_rule_hdl[j][i] = 0;
			IPACM_Iface::ipacmcfg->decreaseFltRuleCount(rx_prop->rx[idx].src_pipe, IPA_IP_v6, num_wan_prefix_rules[j]);
			num_wan_prefix_rules[j] = 0;
		}

		if (IPACM_Iface::ipacmcfg->num_ipv6_prefixes == 0 && IPACM_Iface::ipacmcfg->num_no_offload_ipv6_prefix == 0)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "no need configure prefix rules \n");
			continue;
		}

		/* for MPDN case, need to query VLAN and mtus */
		if (IPACM_Iface::ipacmcfg->ipacm_mpdn_enable)
		{
			if (IPACM_Wan::isWanUP_V6(ipa_if_num) || (IPACM_Iface::ipacmcfg->iface_in_vlan_mode(dev_name) && IPACM_Wan::isVlanWanUP_V6(true)))
			{
				for (i = 0; i < IPACM_Iface::ipacmcfg->num_ipv6_prefixes; i++)
				{
					vid[i] = IPACM_Iface::ipacmcfg->ipa_ipv6_prefixes[i].vlan_id;
					if (!vid[i]) mtu[i] = DEFAULT_MTU_SIZE;
					else IPACM_Wan::GetV6MTUByPrefix(&mtu[i], IPACM_Iface::ipacmcfg->ipa_ipv6_prefixes[i].addr); //might be able to get MTU by vid now
					IPACM_LOG(IPACM_LOG_DEBUG, "mtu = %d for prefix %d\n", mtu[i], i);

					if (mtu[i] < DEFAULT_MTU_SIZE) mtu_rule_cnt++;
					else IPACM_LOG(IPACM_LOG_DEBUG, "Mtu size is unchanged. No need to install mtu rule for above prefix\n");

				}
				IPACM_LOG(IPACM_LOG_DEBUG, "total %d MTU rules are needed\n", mtu_rule_cnt);
			}
		}

		len = sizeof(struct ipa_ioc_add_flt_rule_after) + (IPACM_Iface::ipacmcfg->num_ipv6_prefixes + IPACM_Iface::ipacmcfg->num_no_offload_ipv6_prefix + mtu_rule_cnt) * sizeof(struct ipa_flt_rule_add);
		pFilteringTable = (struct ipa_ioc_add_flt_rule_after *)malloc(len);
		if (!pFilteringTable)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate ipa_ioc_add_flt_rule_after memory...\n");
			return IPACM_FAILURE;
		}
		memset(pFilteringTable, 0, len);

		pFilteringTable->commit = 1;
		pFilteringTable->ip = IPA_IP_v6;
		pFilteringTable->num_rules = num_wan_prefix_rules[j] = (uint8_t)IPACM_Iface::ipacmcfg->num_ipv6_prefixes + IPACM_Iface::ipacmcfg->num_no_offload_ipv6_prefix + mtu_rule_cnt;
		if (pFilteringTable->num_rules > IPA_MAX_IPV6_NO_OFFLOAD_PREFIX_FLT_RULE + IPA_MAX_MTU_ENTRIES)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Number of rules crossed the maximum available space\n");
			res = IPACM_FAILURE;
			goto fail;
		}
		pFilteringTable->ep = rx_prop->rx[idx].src_pipe;
		pFilteringTable->add_after_hdl = mtu_flt_rule_offset[j][IPA_IP_v6];

		memset(&flt_rule, 0, sizeof(struct ipa_flt_rule_add));
		flt_rule.status = -1;
		flt_rule.at_rear = 1;
		flt_rule.rule.retain_hdr = 1;
		flt_rule.rule.to_uc = 0;
		flt_rule.rule.action = IPA_PASS_TO_EXCEPTION;
		flt_rule.rule.eq_attrib_type = 0;
		/* first install DST address exception rules for offloaded PDNs */
		for (i = 0; i < (IPACM_Iface::ipacmcfg->num_ipv6_prefixes); i++)
		{
			/* add private prefix rule for ipv6 */
			flt_rule.rule.action = IPA_PASS_TO_EXCEPTION;
			flt_rule.rule.eq_attrib_type = 0;
			memcpy(&flt_rule.rule.attrib, &rx_prop->rx[idx].attrib, sizeof(flt_rule.rule.attrib));
			flt_rule.rule.attrib.attrib_mask |= IPA_FLT_DST_ADDR;
			flt_rule.rule.attrib.u.v6.dst_addr[0] = IPACM_Iface::ipacmcfg->ipa_ipv6_prefixes[i].addr[0];
			flt_rule.rule.attrib.u.v6.dst_addr[1] = IPACM_Iface::ipacmcfg->ipa_ipv6_prefixes[i].addr[1];
			flt_rule.rule.attrib.u.v6.dst_addr[2] = 0x0;
			flt_rule.rule.attrib.u.v6.dst_addr[3] = 0x0;
			flt_rule.rule.attrib.u.v6.dst_addr_mask[0] = 0xFFFFFFFF;
			flt_rule.rule.attrib.u.v6.dst_addr_mask[1] = 0xFFFFFFFF;
			flt_rule.rule.attrib.u.v6.dst_addr_mask[2] = 0x0;
			flt_rule.rule.attrib.u.v6.dst_addr_mask[3] = 0x0;

			if(vid[i] && !IPACM_Iface::ipacmcfg->is_dummy_VID(vid[i]) &&
				IPACM_Iface::ipacmcfg->iface_in_vlan_mode(dev_name))
			{
				flt_rule.rule.attrib.attrib_mask |= IPA_FLT_VLAN_ID;
				flt_rule.rule.attrib.vlan_id = vid[i];
			}

			memcpy(&(pFilteringTable->rules[i]), &flt_rule, sizeof(struct ipa_flt_rule_add));
			IPACM_LOG(IPACM_LOG_DEBUG, " IPACM v6 prefix as: 0x[%X][%X] entry(%d)\n",
					   flt_rule.rule.attrib.u.v6.dst_addr[0],
					   flt_rule.rule.attrib.u.v6.dst_addr[1], i);

			/* add corresponding MTU rule for ipv6 */
			if (mtu[i] > 0 && mtu[i] < DEFAULT_MTU_SIZE)
			{
				memcpy(&flt_rule.rule.attrib, &rx_prop->rx[idx].attrib, sizeof(flt_rule.rule.attrib));

				if (!vid[i] || IPACM_Iface::ipacmcfg->is_dummy_VID(vid[i]))
				{
					flt_rule.rule.attrib.u.v6.src_addr[0] = IPACM_Iface::ipacmcfg->ipa_ipv6_prefixes[i].addr[0];
					flt_rule.rule.attrib.u.v6.src_addr[1] = IPACM_Iface::ipacmcfg->ipa_ipv6_prefixes[i].addr[1];
					flt_rule.rule.attrib.u.v6.src_addr[2] = 0x0;
					flt_rule.rule.attrib.u.v6.src_addr[3] = 0x0;
					flt_rule.rule.attrib.u.v6.src_addr_mask[0] = 0xFFFFFFFF;
					flt_rule.rule.attrib.u.v6.src_addr_mask[1] = 0xFFFFFFFF;
					flt_rule.rule.attrib.u.v6.src_addr_mask[2] = 0x0;
					flt_rule.rule.attrib.u.v6.src_addr_mask[3] = 0x0;
					flt_rule.rule.attrib.attrib_mask &= ~IPA_FLT_DST_ADDR;
					flt_rule.rule.attrib.attrib_mask |= IPA_FLT_SRC_ADDR;
				}
				else
				{
					flt_rule.rule.attrib.attrib_mask &= ~IPA_FLT_DST_ADDR;
					flt_rule.rule.attrib.attrib_mask |= IPA_FLT_VLAN_ID;
					flt_rule.rule.attrib.vlan_id = vid[i];
				}
				if (construct_mtu_rule(&flt_rule.rule, IPA_IP_v6, mtu[i])) IPACM_LOG(IPACM_LOG_ERR, "Failed to modify MTU filtering rule.\n");
				memcpy(&(pFilteringTable->rules[mtu_rule_idx++]), &flt_rule, sizeof(struct ipa_flt_rule_add));

				IPACM_LOG(IPACM_LOG_DEBUG, "Succesfully constructed v6 MTU rule for vlan id %d\n", vid[i]);
			}
		}

		flt_rule.rule.eq_attrib_type = 0;
		memcpy(&flt_rule.rule.attrib, &rx_prop->rx[idx].attrib, sizeof(flt_rule.rule.attrib));
		flt_rule.rule.attrib.attrib_mask |= IPA_FLT_SRC_ADDR;
		/* now install SRC address exception rules for no offload PDNs */
		for (i = 0; i < (IPACM_Iface::ipacmcfg->num_no_offload_ipv6_prefix); i++)
		{
			flt_rule.rule.attrib.u.v6.src_addr[0] = IPACM_Iface::ipacmcfg->ipa_no_offload_ipv6_prefixes[i][0];
			flt_rule.rule.attrib.u.v6.src_addr[1] = IPACM_Iface::ipacmcfg->ipa_no_offload_ipv6_prefixes[i][1];
			flt_rule.rule.attrib.u.v6.src_addr[2] = 0x0;
			flt_rule.rule.attrib.u.v6.src_addr[3] = 0x0;
			flt_rule.rule.attrib.u.v6.src_addr_mask[0] = 0xFFFFFFFF;
			flt_rule.rule.attrib.u.v6.src_addr_mask[1] = 0xFFFFFFFF;
			flt_rule.rule.attrib.u.v6.src_addr_mask[2] = 0x0;
			flt_rule.rule.attrib.u.v6.src_addr_mask[3] = 0x0;
			memcpy(&(pFilteringTable->rules[IPACM_Iface::ipacmcfg->num_ipv6_prefixes + i]), &flt_rule, sizeof(struct ipa_flt_rule_mdfy));
			IPACM_LOG(IPACM_LOG_DEBUG, " IPACM v6 no offload prefix as: 0x[%X][%X] entry(%d)\n",
					   flt_rule.rule.attrib.u.v6.src_addr[0],
					   flt_rule.rule.attrib.u.v6.src_addr[1],
					   IPACM_Iface::ipacmcfg->num_ipv6_prefixes + i);
			flt_rule.rule.attrib.attrib_mask |= IPA_FLT_SRC_ADDR;
		}

		if (false == m_filtering.AddFilteringRuleAfter(pFilteringTable))
		{
			IPACM_LOG(IPACM_LOG_ERR, "Failed to add prefix filtering rules.\n");
			res = IPACM_FAILURE;
			goto fail;
		}
		IPACM_Iface::ipacmcfg->increaseFltRuleCount(rx_prop->rx[idx].src_pipe, IPA_IP_v6, num_wan_prefix_rules[j]);

		/* save the rule hdls */
		for (i = 0; i < num_wan_prefix_rules[j]; i++)
			ipv6_prefix_flt_rule_hdl[j][i] = pFilteringTable->rules[i].flt_rule_hdl;

		if(ipa_if_cate == ODU_IF && strncmp(dev_name, ETH_INTF, sizeof(dev_name)) == 0 &&
			num_wan_prefix_rules[j] > 0)
		{
			IPACM_Iface::odu_subnet_fl_rule_hdl[IPA_IP_v6] = ipv6_prefix_flt_rule_hdl[j][num_wan_prefix_rules[j] - 1];
		}

		if(pFilteringTable != NULL)
		{
			free(pFilteringTable);
			pFilteringTable = NULL;
		}
	}
fail:
	if(pFilteringTable != NULL)
	{
		free(pFilteringTable);
	}
	return res;
}
#endif

#ifdef FEATURE_IPV6_NAT
/* construct 1st pass v6NAT flt-rule to trigger v6ct */
int IPACM_Lan::add_ipv6_nat_ula_prefix_flt_rule()
{
	int len;
	struct ipa_ioc_add_flt_rule* flt_rule;
	struct ipa_flt_rule_add flt_rule_entry;
	int rule_cnt = 1;
	ipacm_ext_prop* ext_prop = NULL;
	int res = IPACM_SUCCESS;

	if(rx_prop == NULL || tx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "no valid props\n");
		return IPACM_FAILURE;
	}
	IPACM_LOG(IPACM_LOG_DEBUG, "adding ULA prefix rule to send packets to IPv6 NAT\n");

	len = sizeof(struct ipa_ioc_add_flt_rule) + rule_cnt * sizeof(struct ipa_flt_rule_add);

	flt_rule = (struct ipa_ioc_add_flt_rule *)calloc(rule_cnt, len);
	if(!flt_rule)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Error Locate ipa_flt_rule_add memory...\n");
		return IPACM_FAILURE;
	}

	ext_prop = IPACM_Iface::ipacmcfg->GetExtProp(IPA_IP_v6);

	flt_rule->commit = 1;
	flt_rule->ep = rx_prop->rx[0].src_pipe;
	flt_rule->global = false;
	flt_rule->ip = IPA_IP_v6;
	flt_rule->num_rules = rule_cnt;

	memset(&flt_rule_entry, 0, sizeof(struct ipa_flt_rule_add));

	flt_rule_entry.rule.retain_hdr = 1;
	flt_rule_entry.rule.to_uc = 0;
	flt_rule_entry.rule.eq_attrib_type = 0;
	flt_rule_entry.at_rear = true;
	flt_rule_entry.flt_rule_hdl = -1;
	flt_rule_entry.status = -1;
	flt_rule_entry.rule.action = IPA_PASS_TO_SRC_NAT;
	/*
	 * this is the first pass rule, packet shall do another pass
	 * before reaching the RT block but we must provide valid rt table hdl
	 */
	 /* get rt_tbl_v6 handle */
	if(false == m_routing.GetRoutingTable(&IPACM_Iface::ipacmcfg->rt_tbl_v6))
	{
		IPACM_LOG(IPACM_LOG_INFO, "m_routing.GetRoutingTable(&IPACM_Iface::ipacmcfg->rt_tbl_v6=0x%p) Failed.\n", &IPACM_Iface::ipacmcfg->rt_tbl_v6);
		res = IPACM_FAILURE;
		goto fail;
	}
	flt_rule_entry.rule.rt_tbl_hdl = IPACM_Iface::ipacmcfg->rt_tbl_v6.hdl;
	IPACM_LOG(IPACM_LOG_DEBUG, "rt_tbl_v6.hdl %d\n", flt_rule_entry.rule.rt_tbl_hdl);
#ifdef FEATURE_IPA_V3
	flt_rule_entry.rule.hashable = true;
#endif
	memcpy(&flt_rule_entry.rule.attrib, &rx_prop->rx[0].attrib, sizeof(flt_rule_entry.rule.attrib));
	flt_rule_entry.rule.attrib.u.v6.src_addr[0] = 0xFD000000;
	flt_rule_entry.rule.attrib.u.v6.src_addr[1] = 0x0;
	flt_rule_entry.rule.attrib.u.v6.src_addr[2] = 0x0;
	flt_rule_entry.rule.attrib.u.v6.src_addr[3] = 0x0;
	flt_rule_entry.rule.attrib.u.v6.src_addr_mask[0] = 0xFF000000;
	flt_rule_entry.rule.attrib.u.v6.src_addr_mask[1] = 0x0;
	flt_rule_entry.rule.attrib.u.v6.src_addr_mask[2] = 0x0;
	flt_rule_entry.rule.attrib.u.v6.src_addr_mask[3] = 0x0;
	flt_rule_entry.rule.attrib.attrib_mask |= IPA_FLT_SRC_ADDR;
	memcpy(&(flt_rule->rules[0]), &flt_rule_entry, sizeof(struct ipa_flt_rule_add));

	if(m_filtering.AddFilteringRule(flt_rule) == false)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Error Adding Filtering rule, aborting...\n");
		res = IPACM_FAILURE;
		goto fail;
	}
	else
	{
		IPACM_Iface::ipacmcfg->increaseFltRuleCount(rx_prop->rx[0].src_pipe, IPA_IP_v6, 1);
		ipv6_nat_ula_prefix_flt_rule_hdl = flt_rule->rules[0].flt_rule_hdl;
		IPACM_LOG(IPACM_LOG_INFO, "IPv6 ULA prefix filter rule HDL:0x%x\n", ipv6_nat_ula_prefix_flt_rule_hdl);
	}
fail:
	free(flt_rule);
	return res;
}

void IPACM_Lan::delete_ipv6_nat_ula_prefix_flt_rule()
{
	if(m_filtering.DeleteFilteringHdls(&ipv6_nat_ula_prefix_flt_rule_hdl, IPA_IP_v6, 1) == false)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to delete ipv6 prefix flt rule.\n");
		return;
	}
	IPACM_Iface::ipacmcfg->decreaseFltRuleCount(rx_prop->rx[0].src_pipe, IPA_IP_v6, 1);
	return;
}
#endif
int IPACM_Lan::install_ipv6_prefix_flt_rule(uint32_t* prefix)
{
	if(prefix == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "IPv6 prefix is empty.\n");
		return IPACM_FAILURE;
	}
	IPACM_LOG(IPACM_LOG_DEBUG, "Receive IPv6 prefix: 0x%08x%08x.\n", prefix[0], prefix[1]);

	int len;
	struct ipa_ioc_add_flt_rule* flt_rule;
	struct ipa_flt_rule_add flt_rule_entry;
	int rule_cnt = 1;
	int j, idx = 0;

	uint16_t mtu = IPACM_Wan::queryMTU(ipa_if_num, IPA_IP_v6);
	if (mtu > 0)
		rule_cnt ++;

	if(rx_prop == NULL || tx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "no valid props\n");
		return IPACM_FAILURE;
	}

	for (j = 0; j < rx_prop->num_rx_props / 2 && j < IPA_MAX_NUM_PROPS; j++)
	{
		idx = j * 2;
		IPACM_LOG(IPACM_LOG_DEBUG, "Install rules at idx %d\n", idx);

		len = sizeof(struct ipa_ioc_add_flt_rule) + rule_cnt * sizeof(struct ipa_flt_rule_add);

		flt_rule = (struct ipa_ioc_add_flt_rule *)calloc(rule_cnt, len);
		if (!flt_rule)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Error Locate ipa_flt_rule_add memory...\n");
			return IPACM_FAILURE;
		}

		flt_rule->commit = 1;
		flt_rule->ep = rx_prop->rx[idx].src_pipe;
		flt_rule->global = false;
		flt_rule->ip = IPA_IP_v6;
		flt_rule->num_rules = rule_cnt;

		memset(&flt_rule_entry, 0, sizeof(struct ipa_flt_rule_add));

		flt_rule_entry.rule.retain_hdr = 1;
		flt_rule_entry.rule.to_uc = 0;
		flt_rule_entry.rule.eq_attrib_type = 0;
		flt_rule_entry.at_rear = true;
		flt_rule_entry.flt_rule_hdl = -1;
		flt_rule_entry.status = -1;
		flt_rule_entry.rule.action = IPA_PASS_TO_EXCEPTION;
#ifdef FEATURE_IPA_V3
		flt_rule_entry.rule.hashable = true;
#endif
		memcpy(&flt_rule_entry.rule.attrib, &rx_prop->rx[idx].attrib, sizeof(flt_rule_entry.rule.attrib));
		flt_rule_entry.rule.attrib.attrib_mask |= IPA_FLT_DST_ADDR;
		flt_rule_entry.rule.attrib.u.v6.dst_addr[0] = prefix[0];
		flt_rule_entry.rule.attrib.u.v6.dst_addr[1] = prefix[1];
		flt_rule_entry.rule.attrib.u.v6.dst_addr[2] = 0x0;
		flt_rule_entry.rule.attrib.u.v6.dst_addr[3] = 0x0;
		flt_rule_entry.rule.attrib.u.v6.dst_addr_mask[0] = 0xFFFFFFFF;
		flt_rule_entry.rule.attrib.u.v6.dst_addr_mask[1] = 0xFFFFFFFF;
		flt_rule_entry.rule.attrib.u.v6.dst_addr_mask[2] = 0x0;
		flt_rule_entry.rule.attrib.u.v6.dst_addr_mask[3] = 0x0;
		memcpy(&(flt_rule->rules[0]), &flt_rule_entry, sizeof(struct ipa_flt_rule_add));

		memcpy(&flt_rule_entry.rule.attrib, &rx_prop->rx[idx].attrib, sizeof(flt_rule_entry.rule.attrib)); // this will remove the IPA_FLT_DST_ADDR
		flt_rule_entry.rule.attrib.u.v6.src_addr[3] = prefix[0];
		flt_rule_entry.rule.attrib.u.v6.src_addr[2] = prefix[1];
		flt_rule_entry.rule.attrib.u.v6.src_addr[1] = 0x0;
		flt_rule_entry.rule.attrib.u.v6.src_addr[0] = 0x0;
		flt_rule_entry.rule.attrib.u.v6.src_addr_mask[3] = 0xFFFFFFFF;
		flt_rule_entry.rule.attrib.u.v6.src_addr_mask[2] = 0xFFFFFFFF;
		flt_rule_entry.rule.attrib.u.v6.src_addr_mask[1] = 0x0;
		flt_rule_entry.rule.attrib.u.v6.src_addr_mask[0] = 0x0;
		flt_rule_entry.rule.attrib.attrib_mask |= IPA_FLT_SRC_ADDR;

		/* Add an MTU rule with every new private prefix */
		if (mtu > 0)
		{
			if (construct_mtu_rule(&flt_rule_entry.rule, IPA_IP_v6, mtu)) {
				IPACM_LOG(IPACM_LOG_ERR, "Failed to add MTU filtering rule.\n");
			}
			else {
				memcpy(&(flt_rule->rules[1]), &flt_rule_entry, sizeof(struct ipa_flt_rule_add));
			}
		}

		if (m_filtering.AddFilteringRule(flt_rule) == false)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Error Adding Filtering rule, aborting...\n");
			free(flt_rule);
			return IPACM_FAILURE;
		}
		else
		{
			IPACM_Iface::ipacmcfg->increaseFltRuleCount(rx_prop->rx[idx].src_pipe,
				IPA_IP_v6, IPv6_PREFIX_DEFAULT_PDN_RULE_NUM);
			ipv6_prefix_flt_rule_hdl[j][0] = flt_rule->rules[0].flt_rule_hdl;
			num_wan_prefix_rules[j]++;
			IPACM_LOG(IPACM_LOG_INFO, "IPv6 prefix filter rule HDL:0x%x\n", ipv6_prefix_flt_rule_hdl[j][0]);
			if (rule_cnt > 1)
			{
				ipv6_prefix_flt_rule_hdl[j][1] = flt_rule->rules[1].flt_rule_hdl;
				IPACM_LOG(IPACM_LOG_INFO, "IPv6 prefix MTU filter rule HDL:0x%x\n", ipv6_prefix_flt_rule_hdl[j][1]);
				num_wan_prefix_rules[j]++;
			}
			free(flt_rule);
		}
	}
	return IPACM_SUCCESS;
}

void IPACM_Lan::delete_ipv6_prefix_flt_rule()
{
	int idx = 0;
	int j = 0;

	for (j = 0; j < rx_prop->num_rx_props / 2 && j < IPA_MAX_NUM_PROPS; j++)
	{
		idx = j * 2;
		IPACM_LOG(IPACM_LOG_DEBUG, "Install rules at idx %d\n", idx);

		if (m_filtering.DeleteFilteringHdls(&ipv6_prefix_flt_rule_hdl[j][0], IPA_IP_v6, IPv6_PREFIX_DEFAULT_PDN_RULE_NUM) == false)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Failed to delete ipv6 prefix flt rule.\n");
			return;
		}
		for (int i = 0; i < IPv6_PREFIX_DEFAULT_PDN_RULE_NUM; i++)
			ipv6_prefix_flt_rule_hdl[j][i] = 0;
		IPACM_Iface::ipacmcfg->decreaseFltRuleCount(rx_prop->rx[idx].src_pipe, IPA_IP_v6, IPv6_PREFIX_DEFAULT_PDN_RULE_NUM);
		num_wan_prefix_rules[j] = 0;
	}
	return;
}

int IPACM_Lan::handle_addr_evt_odu_bridge(ipacm_event_data_addr* data)
{
	int fd, res = IPACM_SUCCESS;
	struct in6_addr ipv6_addr;
	if(data == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to get interface IP address.\n");
		return IPACM_FAILURE;
	}

	if(data->iptype == IPA_IP_v6)
	{
		fd = open(IPACM_Iface::ipacmcfg->DEVICE_NAME_ODU, O_RDWR);
		if(fd == 0)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Failed to open %s.\n", IPACM_Iface::ipacmcfg->DEVICE_NAME_ODU);
			return IPACM_FAILURE;
		}

		memcpy(&ipv6_addr, data->ipv6_addr, sizeof(struct in6_addr));

		if( ioctl(fd, ODU_BRIDGE_IOC_SET_LLV6_ADDR, &ipv6_addr) )
		{
			IPACM_LOG(IPACM_LOG_ERR, "Failed to write IPv6 address to odu driver.\n");
			res = IPACM_FAILURE;
		}
		num_dft_rt_v6++;
		close(fd);
	}

	return res;
}

ipa_hdr_proc_type IPACM_Lan::eth_bridge_get_hdr_proc_type(ipa_hdr_l2_type t1,
	ipa_hdr_l2_type t2,
	struct ipa_eth_II_to_eth_II_ex_procparams &generic_params)
{
	switch(t1) {
	case IPA_HDR_L2_ETHERNET_II:
		if(t2 == IPA_HDR_L2_ETHERNET_II)
			return IPA_HDR_PROC_ETHII_TO_ETHII;
		if(t2 == IPA_HDR_L2_802_3)
			return IPA_HDR_PROC_ETHII_TO_802_3;
		/* support non-vlan -> vlan */
		if(t2 == IPA_HDR_L2_802_1Q) {
			generic_params.input_ethhdr_negative_offset = 14;
			generic_params.output_ethhdr_negative_offset = 18;
			return IPA_HDR_PROC_ETHII_TO_ETHII_EX;
		}
		break;
	case IPA_HDR_L2_802_3:
		if(t2 == IPA_HDR_L2_ETHERNET_II)
			return IPA_HDR_PROC_802_3_TO_ETHII;
		if(t2 == IPA_HDR_L2_802_3)
			return IPA_HDR_PROC_802_3_TO_802_3;
		break;
	case IPA_HDR_L2_802_1Q:
		if(t2 == IPA_HDR_L2_802_1Q) {
			generic_params.input_ethhdr_negative_offset = 18;
			generic_params.output_ethhdr_negative_offset = 18;
			return IPA_HDR_PROC_ETHII_TO_ETHII_EX;
		}
		/* support non-vlan -> vlan */
		if(t2 == IPA_HDR_L2_ETHERNET_II) {
			generic_params.input_ethhdr_negative_offset = 18;
			generic_params.output_ethhdr_negative_offset = 14;
			return IPA_HDR_PROC_ETHII_TO_ETHII_EX;
		}
		break;
	default:
		return IPA_HDR_PROC_NONE;
	}

	return IPA_HDR_PROC_NONE;
}

int IPACM_Lan::eth_bridge_get_hdr_template_hdl(uint32_t* hdr_hdl)
{
	if(hdr_hdl == NULL)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "Hdr handle pointer is empty.\n");
		return IPACM_FAILURE;
	}

	struct ipa_ioc_get_hdr hdr;
	memset(&hdr, 0, sizeof(hdr));

	memcpy(hdr.name, tx_prop->tx[0].hdr_name, sizeof(hdr.name));
	if(m_header.GetHeaderHandle(&hdr) == false)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to get template hdr hdl.\n");
		return IPACM_FAILURE;
	}

	*hdr_hdl = hdr.hdl;
	return IPACM_SUCCESS;
}

int IPACM_Lan::eth_bridge_get_vlan_hdr_template_hdl(uint32_t* hdr_hdl, uint16_t vlan_id)
{
	struct ipa_ioc_copy_hdr sCopyHeader;
	struct ipa_ioc_add_hdr hdr;
	uint8_t hdr_len;
	struct ipa_ioc_add_hdr *pHeaderDescriptor = NULL;
	int len = 0;

	if(tx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "No tx prop.\n");
		return IPACM_FAILURE;
	}
	memset(&hdr, 0, sizeof(hdr));
	memset(&sCopyHeader, 0, sizeof(sCopyHeader));
	memcpy(sCopyHeader.name,
				tx_prop->tx[0].hdr_name,
				sizeof(sCopyHeader.name));

	IPACM_LOG(IPACM_LOG_INFO, "header name: %s\n", sCopyHeader.name);
	if (m_header.CopyHeader(&sCopyHeader) == false)
	{
		perror("ioctl copy header failed");
		IPACM_LOG(IPACM_LOG_ERR, "ioctl copy header failed\n");
		return IPACM_FAILURE;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "header length: %d, partial: %d\n", sCopyHeader.hdr_len, sCopyHeader.is_partial);

	hdr_len = sCopyHeader.hdr_len;
	len = sizeof(struct ipa_ioc_add_hdr) + (1 * sizeof(struct ipa_hdr_add));
		pHeaderDescriptor = (struct ipa_ioc_add_hdr *)calloc(1, len);
		if (pHeaderDescriptor == NULL)
	{
			IPACM_LOG(IPACM_LOG_ERR, "calloc failed to allocate pHeaderDescriptor\n");
			return IPACM_FAILURE;
	}
	pHeaderDescriptor->hdr[0].hdr_len = sCopyHeader.hdr_len;
	memcpy(pHeaderDescriptor->hdr[0].hdr,
					sCopyHeader.hdr,
					pHeaderDescriptor->hdr[0].hdr_len);
	pHeaderDescriptor->num_hdrs = 1;
	pHeaderDescriptor->hdr[0].type = sCopyHeader.type;
	pHeaderDescriptor->hdr[0].hdr_hdl = -1;
	pHeaderDescriptor->hdr[0].is_partial = sCopyHeader.is_partial;
	pHeaderDescriptor->hdr[0].status = -1;
	pHeaderDescriptor->hdr[0].hdr[hdr_len - 3] = (uint8_t)vlan_id & 0xFF;
	pHeaderDescriptor->hdr[0].hdr[hdr_len - 4] = (uint8_t)(vlan_id >> 8) & 0xFF;
	memset(pHeaderDescriptor->hdr[0].name, 0,
					 sizeof(pHeaderDescriptor->hdr[0].name));
	snprintf(pHeaderDescriptor->hdr[0].name, sizeof(pHeaderDescriptor->hdr[0].name),
		"eth0_ipv4_vlan%d", vlan_id);
	if(m_header.AddHeader(pHeaderDescriptor) == false ||
			pHeaderDescriptor->hdr[0].status != 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "ioctl IPA_IOC_ADD_HDR failed: %d\n", pHeaderDescriptor->hdr[0].status);
		free(pHeaderDescriptor);
		return IPACM_FAILURE;
	}

	*hdr_hdl = pHeaderDescriptor->hdr[0].hdr_hdl;
	vlan_hdr_hdl = pHeaderDescriptor->hdr[0].hdr_hdl;

	free(pHeaderDescriptor);
	return IPACM_SUCCESS;
}

int IPACM_Lan::handle_cradle_wan_mode_switch(bool is_wan_bridge_mode)
{
	struct ipa_flt_rule_mdfy flt_rule_entry;
	int len = 0;
	ipa_ioc_mdfy_flt_rule *m_pFilteringTable;

	IPACM_LOG(IPACM_LOG_DEBUG, "Handle wan mode swtich: is wan bridge mode?%d\n", is_wan_bridge_mode);

	if (rx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "No rx properties registered for iface %s\n", dev_name);
		return IPACM_SUCCESS;
	}

	len = sizeof(struct ipa_ioc_mdfy_flt_rule) + (1 * sizeof(struct ipa_flt_rule_mdfy));
	m_pFilteringTable = (struct ipa_ioc_mdfy_flt_rule *)calloc(1, len);
	if (m_pFilteringTable == NULL)
	{
		perror("Error Locate ipa_ioc_mdfy_flt_rule memory...\n");
		IPACM_LOG(IPACM_LOG_ERR, "Error Locate ipa_ioc_mdfy_flt_rule memory...\n");
		return IPACM_FAILURE;
	}

	m_pFilteringTable->commit = 1;
	m_pFilteringTable->ip = IPA_IP_v4;
	m_pFilteringTable->num_rules = (uint8_t)1;

	IPACM_LOG(IPACM_LOG_DEBUG, "Retrieving routing handle for table: %s\n",
					 IPACM_Iface::ipacmcfg->rt_tbl_wan_v4.name);
	if (false == m_routing.GetRoutingTable(&IPACM_Iface::ipacmcfg->rt_tbl_wan_v4))
	{
		IPACM_LOG(IPACM_LOG_INFO, "m_routing.GetRoutingTable(&IPACM_Iface::ipacmcfg->rt_tbl_wan_v4=0x%p) Failed.\n",
						 &IPACM_Iface::ipacmcfg->rt_tbl_wan_v4);
		free(m_pFilteringTable);
		return IPACM_FAILURE;
	}
	IPACM_LOG(IPACM_LOG_DEBUG, "Routing handle for table: %d\n", IPACM_Iface::ipacmcfg->rt_tbl_wan_v4.hdl);


	memset(&flt_rule_entry, 0, sizeof(struct ipa_flt_rule_mdfy)); // Zero All Fields
	flt_rule_entry.status = -1;

	for (int i = 0; i < IPA_MAX_NUM_OFFLOAD_VLANS; i++)
	{
		if (!vlan_sta_info[i].v4_flt_hdl)
		{
			flt_rule_entry.rule_hdl = vlan_sta_info[i].v4_flt_hdl;
			break;
		}
	}

	flt_rule_entry.rule.retain_hdr = 0;
	flt_rule_entry.rule.to_uc = 0;
	flt_rule_entry.rule.eq_attrib_type = 0;
	if(is_wan_bridge_mode)
	{
		flt_rule_entry.rule.action = IPA_PASS_TO_ROUTING;
	}
	else
	{
		flt_rule_entry.rule.action = IPA_PASS_TO_SRC_NAT;
	}
	flt_rule_entry.rule.rt_tbl_hdl = IPACM_Iface::ipacmcfg->rt_tbl_wan_v4.hdl;

	memcpy(&flt_rule_entry.rule.attrib,
				 &rx_prop->rx[0].attrib,
				 sizeof(flt_rule_entry.rule.attrib));

	flt_rule_entry.rule.attrib.attrib_mask |= IPA_FLT_DST_ADDR;
	flt_rule_entry.rule.attrib.u.v4.dst_addr_mask = 0x0;
	flt_rule_entry.rule.attrib.u.v4.dst_addr = 0x0;

	memcpy(&m_pFilteringTable->rules[0], &flt_rule_entry, sizeof(flt_rule_entry));
	if (false == m_filtering.ModifyFilteringRule(m_pFilteringTable))
	{
		IPACM_LOG(IPACM_LOG_ERR, "Error Modifying RuleTable(0) to Filtering, aborting...\n");
		free(m_pFilteringTable);
		return IPACM_FAILURE;
	}
	else
	{
		IPACM_LOG(IPACM_LOG_INFO, "flt rule hdl = %d, status = %d\n",
						 m_pFilteringTable->rules[0].rule_hdl,
						 m_pFilteringTable->rules[0].status);
	}
	free(m_pFilteringTable);
	return IPACM_SUCCESS;
}

/*handle reset usb-client rt-rules */
int IPACM_Lan::handle_tethering_stats_event(ipa_get_data_stats_resp_msg_v01 *data)
{
	int cnt, pipe_len, fd;
	uint64_t num_ul_packets, num_ul_bytes;
	uint64_t num_dl_packets, num_dl_bytes;
	bool ul_pipe_found, dl_pipe_found;
	FILE *fp = NULL;

	fd = open(IPA_DEVICE_NAME, O_RDWR);
	if (fd < 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed opening %s.\n", IPA_DEVICE_NAME);
		return IPACM_FAILURE;
	}

	ul_pipe_found = false;
	dl_pipe_found = false;
	num_ul_packets = 0;
	num_dl_packets = 0;
	num_ul_bytes = 0;
	num_dl_bytes = 0;

	if (data->dl_dst_pipe_stats_list_valid)
	{
		if(tx_prop != NULL)
		{
			for (pipe_len = 0; pipe_len < data->dl_dst_pipe_stats_list_len; pipe_len++)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Check entry(%d) dl_dst_pipe(%d)\n", pipe_len, data->dl_dst_pipe_stats_list[pipe_len].pipe_index);
				for (cnt=0; cnt<tx_prop->num_tx_props; cnt++)
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "Check Tx_prop_entry(%d) pipe(%d)\n", cnt, ioctl(fd, IPA_IOC_QUERY_EP_MAPPING, tx_prop->tx[cnt].dst_pipe));
					if(ioctl(fd, IPA_IOC_QUERY_EP_MAPPING, tx_prop->tx[cnt].dst_pipe) == data->dl_dst_pipe_stats_list[pipe_len].pipe_index)
					{
						/* update the DL stats */
						dl_pipe_found = true;
						num_dl_packets += data->dl_dst_pipe_stats_list[pipe_len].num_ipv4_packets;
						num_dl_packets += data->dl_dst_pipe_stats_list[pipe_len].num_ipv6_packets;
						num_dl_bytes += data->dl_dst_pipe_stats_list[pipe_len].num_ipv4_bytes;
						num_dl_bytes += data->dl_dst_pipe_stats_list[pipe_len].num_ipv6_bytes;
						IPACM_LOG(IPACM_LOG_DEBUG, "Got matched dst-pipe (%d) from %d tx props\n", data->dl_dst_pipe_stats_list[pipe_len].pipe_index, cnt);
						IPACM_LOG(IPACM_LOG_DEBUG, "DL_packets:(%" PRIu64 ") DL_bytes:(%" PRIu64 ")\n", num_dl_packets, num_dl_bytes);
						break;
					}
				}
			}
		}
	}

	if (data->ul_src_pipe_stats_list_valid)
	{
		if(rx_prop != NULL)
		{
			for (pipe_len = 0; pipe_len < data->ul_src_pipe_stats_list_len; pipe_len++)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Check entry(%d) dl_dst_pipe(%d)\n", pipe_len, data->ul_src_pipe_stats_list[pipe_len].pipe_index);
				for (cnt=0; cnt < rx_prop->num_rx_props; cnt++)
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "Check Rx_prop_entry(%d) pipe(%d)\n", cnt, ioctl(fd, IPA_IOC_QUERY_EP_MAPPING, rx_prop->rx[cnt].src_pipe));
					if(ioctl(fd, IPA_IOC_QUERY_EP_MAPPING, rx_prop->rx[cnt].src_pipe) == data->ul_src_pipe_stats_list[pipe_len].pipe_index)
					{
						/* update the UL stats */
						ul_pipe_found = true;
						num_ul_packets += data->ul_src_pipe_stats_list[pipe_len].num_ipv4_packets;
						num_ul_packets += data->ul_src_pipe_stats_list[pipe_len].num_ipv6_packets;
						num_ul_bytes += data->ul_src_pipe_stats_list[pipe_len].num_ipv4_bytes;
						num_ul_bytes += data->ul_src_pipe_stats_list[pipe_len].num_ipv6_bytes;
						IPACM_LOG(IPACM_LOG_DEBUG, "Got matched dst-pipe (%d) from %d tx props\n", data->ul_src_pipe_stats_list[pipe_len].pipe_index, cnt);
						IPACM_LOG(IPACM_LOG_DEBUG, "UL_packets:(%" PRIu64 ") UL_bytes:(%" PRIu64 ")\n", num_ul_packets, num_ul_bytes);
						break;
					}
				}
			}
		}
	}
	close(fd);

	if (ul_pipe_found || dl_pipe_found)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "Update IPA_TETHERING_STATS_UPDATE_EVENT, TX(P%" PRIu64 "/B%" PRIu64 ") RX(P%" PRIu64 "/B%" PRIu64 ") DEV(%.*s) to LTE(%.*s)\n",
					num_ul_packets, num_ul_bytes, num_dl_packets, num_dl_bytes, IPA_IFACE_NAME_LEN, dev_name, IPA_IFACE_NAME_LEN, IPACM_Wan::wan_up_dev_name);

		fp = fopen(IPA_PIPE_STATS_FILE_NAME, "w");
		if ( fp == NULL )
		{
			IPACM_LOG(IPACM_LOG_ERR, "Failed to write pipe stats to %s, error is %d - %s\n",
					IPA_PIPE_STATS_FILE_NAME, errno, strerror(errno));
			return IPACM_FAILURE;
		}

		fprintf(fp, PIPE_STATS, dev_name, IPACM_Wan::wan_up_dev_name,
			num_ul_bytes, num_ul_packets, num_dl_bytes, num_dl_packets);
		fclose(fp);
	}
	return IPACM_SUCCESS;
}

/*handle tether client */
int IPACM_Lan::handle_tethering_client(bool reset, ipacm_client_enum ipa_client)
{
	int cnt, fd, ret = IPACM_SUCCESS;
	int fd_wwan_ioctl = open(WWAN_QMI_IOCTL_DEVICE_NAME, O_RDWR);
	wan_ioctl_set_tether_client_pipe tether_client;

	if(fd_wwan_ioctl < 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to open %s.\n",WWAN_QMI_IOCTL_DEVICE_NAME);
		return IPACM_FAILURE;
	}

	fd = open(IPA_DEVICE_NAME, O_RDWR);
	if (fd < 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed opening %s.\n", IPA_DEVICE_NAME);
		close(fd_wwan_ioctl);
		return IPACM_FAILURE;
	}

	memset(&tether_client, 0, sizeof(tether_client));
	tether_client.reset_client = reset;
	tether_client.ipa_client = ipa_client;

	if(tx_prop != NULL)
	{
		tether_client.dl_dst_pipe_len = tx_prop->num_tx_props;
		for (cnt = 0; cnt < tx_prop->num_tx_props; cnt++)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Tx(%d), dst_pipe: %d, ipa_pipe: %d\n",
					cnt, tx_prop->tx[cnt].dst_pipe,
						ioctl(fd, IPA_IOC_QUERY_EP_MAPPING, tx_prop->tx[cnt].dst_pipe));
			tether_client.dl_dst_pipe_list[cnt] = ioctl(fd, IPA_IOC_QUERY_EP_MAPPING, tx_prop->tx[cnt].dst_pipe);
		}
	}

	if(rx_prop != NULL)
	{
		tether_client.ul_src_pipe_len = rx_prop->num_rx_props;
		for (cnt = 0; cnt < rx_prop->num_rx_props; cnt++)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Rx(%d), src_pipe: %d, ipa_pipe: %d\n",
					cnt, rx_prop->rx[cnt].src_pipe,
						ioctl(fd, IPA_IOC_QUERY_EP_MAPPING, rx_prop->rx[cnt].src_pipe));
			tether_client.ul_src_pipe_list[cnt] = ioctl(fd, IPA_IOC_QUERY_EP_MAPPING, rx_prop->rx[cnt].src_pipe);
		}
	}

	ret = ioctl(fd_wwan_ioctl, WAN_IOC_SET_TETHER_CLIENT_PIPE, &tether_client);
	if (ret != 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed set tether-client-pipe %p with ret %d\n \n", &tether_client, ret);
	}
	IPACM_LOG(IPACM_LOG_DEBUG, "Set tether-client-pipe %p\n", &tether_client);
	close(fd);
	close(fd_wwan_ioctl);
	return ret;
}

/* mac address has to be provided for client related events */
void IPACM_Lan::eth_bridge_post_event(ipa_cm_event_id evt, ipa_ip_type iptype, uint8_t *mac, uint32_t *ipv6_addr, char *iface_name,
	uint16_t VlanID)
{
	ipacm_cmd_q_data eth_bridge_evt;
	ipacm_event_eth_bridge *evt_data_eth_bridge;
	ipacm_event_data_all *evt_data_all;
	const char* eventName;

#ifdef FEATURE_VLAN_MPDN
	if(VlanID && IPACM_Iface::ipacmcfg->is_lan2lan_sw_path(VlanID))
		return;
#endif

	memset(&eth_bridge_evt, 0, sizeof(ipacm_cmd_q_data));
	eth_bridge_evt.event = evt;

	evt_data_eth_bridge = (ipacm_event_eth_bridge*)malloc(sizeof(*evt_data_eth_bridge));
	if(evt_data_eth_bridge == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate memory.\n");
		return;
	}
	memset(evt_data_eth_bridge, 0, sizeof(*evt_data_eth_bridge));

	evt_data_eth_bridge->p_iface = this;
	evt_data_eth_bridge->iptype = iptype;
	if(mac)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "Mac: 0x%02x%02x%02x%02x%02x%02x \n",
			mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
		memcpy(evt_data_eth_bridge->mac_addr, mac, sizeof(evt_data_eth_bridge->mac_addr));
	}
	if(iface_name)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "Iface: %s\n", iface_name);
		memcpy(evt_data_eth_bridge->iface_name, iface_name,
			sizeof(evt_data_eth_bridge->iface_name));
	}
	evt_data_eth_bridge->VlanID = VlanID;
	eth_bridge_evt.evt_data = (void*)evt_data_eth_bridge;
	eventName = IPACM_Iface::ipacmcfg->getEventName(evt);
	if (eventName != NULL)
		IPACM_LOG(IPACM_LOG_DEBUG, "Posting event %s\n", eventName);
	IPACM_EvtDispatcher::PostEvt(&eth_bridge_evt);
}

/* add header processing context and return handle to lan2lan controller */
int IPACM_Lan::eth_bridge_add_hdr_proc_ctx(ipa_hdr_l2_type peer_l2_hdr_type, uint32_t *hdl, char* peer_dev_name)
{
	int len, res = IPACM_SUCCESS;
	uint32_t hdr_template;
	ipa_ioc_add_hdr_proc_ctx* pHeaderProcTable = NULL;
	ipa_bridge_vlan_mapping_info mapping_info;
	uint16_t vlan_id = 0;
	uint8_t priority = 0;

	if(tx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "No tx prop.\n");
		return IPACM_FAILURE;
	}

	len = sizeof(struct ipa_ioc_add_hdr_proc_ctx) + sizeof(struct ipa_hdr_proc_ctx_add);
	pHeaderProcTable = (ipa_ioc_add_hdr_proc_ctx*)malloc(len);
	if(pHeaderProcTable == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Cannot allocate header processing context table.\n");
		return IPACM_FAILURE;
	}

	memset(pHeaderProcTable, 0, len);
	pHeaderProcTable->commit = 1;
	pHeaderProcTable->num_proc_ctxs = 1;
	pHeaderProcTable->proc_ctx[0].type =
		eth_bridge_get_hdr_proc_type(peer_l2_hdr_type,
			tx_prop->tx[0].hdr_l2_type,
			pHeaderProcTable->proc_ctx[0].generic_params);

	/* non-vlan -> vlan */
	if (tx_prop->tx[0].hdr_l2_type == IPA_HDR_L2_802_1Q &&
		peer_l2_hdr_type == IPA_HDR_L2_ETHERNET_II)
	{
		if(peer_dev_name != NULL)
		{
#ifdef IPA_VLAN_PRIORITY
			if(IPACM_Iface::ipacmcfg->get_vlan_id(peer_dev_name, &vlan_id, &priority))
#else
			if(IPACM_Iface::ipacmcfg->get_vlan_id(peer_dev_name, &vlan_id))
#endif
			{
				IPACM_LOG(IPACM_LOG_ERR, "Unable to find VLAN ID for Dev %s\n", peer_dev_name);
			}
		}

		memset(&mapping_info, 0, sizeof(mapping_info));

		/*Query the bridge for dummy_vid iface and extract actual vid from that bridge */
		if(vlan_id > 0 && IPACM_Iface::ipacmcfg->is_dummy_VID(vlan_id))
		{
			mapping_info.vlan_id = vlan_id;
			IPACM_LOG(IPACM_LOG_DEBUG, "Query Bridge for Dummy VID %d\n", vlan_id);
			if(IPACM_Iface::ipacmcfg->get_bridge_vlan_mapping(&mapping_info, true))
			{
				IPACM_LOG(IPACM_LOG_ERR, "Unable to find Bridge for Dummy VLAN ID %d\n", vlan_id);
				res = IPACM_FAILURE;
				goto end;
			}
			vlan_id = 0;
		}
		else
			strlcpy(mapping_info.bridge_name, "bridge0", IF_NAME_LEN);
		
		/*Extract VID from br0 if non-vlan on default or extract from respective bridge */
		if(!IPACM_Iface::ipacmcfg->get_bridge_vlan_mapping(&mapping_info))
		{
			if(vlan_id <= 0 || vlan_id > DUMMY_VLAN_ID_BASE)
			{
				IPACM_LOG(IPACM_LOG_ERR, "Unable to find Bridge for %s\n", mapping_info.bridge_name);
			}
			vlan_id = mapping_info.vlan_id;
		}

		eth_bridge_get_vlan_hdr_template_hdl(&hdr_template, vlan_id);
	}
	else
	{
		eth_bridge_get_hdr_template_hdl(&hdr_template);
	}
	pHeaderProcTable->proc_ctx[0].hdr_hdl = hdr_template;
	if (m_header.AddHeaderProcCtx(pHeaderProcTable) == false)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Adding hdr proc ctx failed with status: %d\n", pHeaderProcTable->proc_ctx[0].status);
		res = IPACM_FAILURE;
		goto end;
	}

	*hdl = pHeaderProcTable->proc_ctx[0].proc_ctx_hdl;

end:
	free(pHeaderProcTable);
	return res;
}

/* add routing rule and return handle to lan2lan controller */
int IPACM_Lan::eth_bridge_add_rt_rule(uint8_t *mac, char *rt_tbl_name, uint32_t hdr_proc_ctx_hdl,
		ipa_hdr_l2_type peer_l2_hdr_type, ipa_ip_type iptype, uint32_t *rt_rule_hdl, int *rt_rule_count)
{
	int i, len, res = IPACM_SUCCESS;
	struct ipa_ioc_add_rt_rule* rt_rule_table = NULL;
	struct ipa_rt_rule_add rt_rule;
	int position, num_rt_rule;

	IPACM_LOG(IPACM_LOG_DEBUG, "Received client MAC 0x%02x%02x%02x%02x%02x%02x.\n",
			mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);

	num_rt_rule = each_client_rt_rule_count[iptype];

	len = sizeof(ipa_ioc_add_rt_rule) + num_rt_rule * sizeof(ipa_rt_rule_add);
	rt_rule_table = (ipa_ioc_add_rt_rule*)malloc(len);
	if (rt_rule_table == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate memory.\n");
		return IPACM_FAILURE;
	}
	memset(rt_rule_table, 0, len);

	rt_rule_table->commit = 1;
	rt_rule_table->ip = iptype;
	rt_rule_table->num_rules = num_rt_rule;
	strlcpy(rt_rule_table->rt_tbl_name, rt_tbl_name, sizeof(rt_rule_table->rt_tbl_name));
	rt_rule_table->rt_tbl_name[IPA_RESOURCE_NAME_MAX-1] = 0;

	memset(&rt_rule, 0, sizeof(ipa_rt_rule_add));
	rt_rule.at_rear = false;
	rt_rule.status = -1;
	rt_rule.rt_rule_hdl = -1;
#ifdef FEATURE_IPA_V3
	rt_rule.rule.hashable = true;
#endif
	rt_rule.rule.hdr_hdl = 0;
	rt_rule.rule.hdr_proc_ctx_hdl = hdr_proc_ctx_hdl;

	position = 0;
	for(i=0; i<iface_query->num_tx_props; i++)
	{
		if(tx_prop->tx[i].ip == iptype)
		{
			if(position >= num_rt_rule || position >= MAX_NUM_PROP)
			{
				IPACM_LOG(IPACM_LOG_ERR, "Number of routing rules already exceeds limit.\n");
				res = IPACM_FAILURE;
				goto end;
			}

			if(ipa_if_cate == WLAN_IF && IPACM_Iface::ipacmcfg->isMCC_Mode)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "In WLAN MCC mode, use alt dst pipe: %d\n",
						tx_prop->tx[i].alt_dst_pipe);
				rt_rule.rule.dst = tx_prop->tx[i].alt_dst_pipe;
			}
			else
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "It is not WLAN MCC mode, use dst pipe: %d\n",
						tx_prop->tx[i].dst_pipe);
				rt_rule.rule.dst = tx_prop->tx[i].dst_pipe;
			}

			memcpy(&rt_rule.rule.attrib, &tx_prop->tx[i].attrib, sizeof(rt_rule.rule.attrib));

			switch(peer_l2_hdr_type)
			{
			case IPA_HDR_L2_ETHERNET_II:
				rt_rule.rule.attrib.attrib_mask |= IPA_FLT_MAC_DST_ADDR_ETHER_II;
				break;
			case IPA_HDR_L2_802_3:
				rt_rule.rule.attrib.attrib_mask |= IPA_FLT_MAC_DST_ADDR_802_3;
				break;
			case IPA_HDR_L2_802_1Q:
				rt_rule.rule.attrib.attrib_mask |= IPA_FLT_MAC_DST_ADDR_802_1Q;
				break;
			default:
				IPACM_LOG(IPACM_LOG_ERR, "unknown header type\n");
				res = IPACM_FAILURE;
				goto end;
			}
			memcpy(rt_rule.rule.attrib.dst_mac_addr, mac, sizeof(rt_rule.rule.attrib.dst_mac_addr));
			memset(rt_rule.rule.attrib.dst_mac_addr_mask, 0xFF, sizeof(rt_rule.rule.attrib.dst_mac_addr_mask));

			memcpy(&(rt_rule_table->rules[position]), &rt_rule, sizeof(rt_rule_table->rules[position]));
			position++;
		}
	}
	if(false == m_routing.AddRoutingRule(rt_rule_table))
	{
		IPACM_LOG(IPACM_LOG_ERR, "Routing rule addition failed!\n");
		res = IPACM_FAILURE;
		goto end;
	}
	else
	{
		*rt_rule_count = position;
		for(i=0; i<position; i++)
			rt_rule_hdl[i] = rt_rule_table->rules[i].rt_rule_hdl;
		IPACM_LOG(IPACM_LOG_INFO, "Added routing rules successfully.\n");
	}

end:
	free(rt_rule_table);
	return res;
}

/* modify routing rule*/
int IPACM_Lan::eth_bridge_modify_rt_rule(uint8_t *mac, uint32_t hdr_proc_ctx_hdl,
		ipa_hdr_l2_type peer_l2_hdr_type, ipa_ip_type iptype, uint32_t *rt_rule_hdl, int rt_rule_count)
{
	struct ipa_ioc_mdfy_rt_rule *rt_rule = NULL;
	struct ipa_rt_rule_mdfy *rt_rule_entry;
	int len, index, res = IPACM_SUCCESS;

	if(tx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "No tx properties\n");
		return IPACM_FAILURE;
	}

	if(ipa_if_cate != WLAN_IF)
	{
		IPACM_LOG(IPACM_LOG_INFO, "This is not WLAN IF, no need to modify rt rule.\n");
		return IPACM_SUCCESS;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "Receive WLAN client MAC 0x%02x%02x%02x%02x%02x%02x.\n",
			mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);

	len = sizeof(struct ipa_ioc_mdfy_rt_rule) + rt_rule_count * sizeof(struct ipa_rt_rule_mdfy);
	rt_rule = (struct ipa_ioc_mdfy_rt_rule *)malloc(len);
	if(rt_rule == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to allocate memory for modify rt rule\n");
		return IPACM_FAILURE;
	}
	memset(rt_rule, 0, len);

	rt_rule->commit = 1;
	rt_rule->num_rules = 0;
	rt_rule->ip = iptype;

	for (index = 0; index < tx_prop->num_tx_props; index++)
	{
		if (tx_prop->tx[index].ip == iptype)
		{
			if (rt_rule->num_rules >= rt_rule_count ||
				rt_rule->num_rules >= MAX_NUM_PROP)
			{
				IPACM_LOG(IPACM_LOG_ERR, "Number of routing rules exceeds limit.\n");
				res = IPACM_FAILURE;
				goto end;
			}

			rt_rule_entry = &rt_rule->rules[rt_rule->num_rules];

			if (IPACM_Iface::ipacmcfg->isMCC_Mode)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "In WLAN MCC mode, use alt dst pipe: %d\n",
						tx_prop->tx[index].alt_dst_pipe);
				rt_rule_entry->rule.dst = tx_prop->tx[index].alt_dst_pipe;
			}
			else
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "In WLAN SCC mode, use dst pipe: %d\n",
						tx_prop->tx[index].dst_pipe);
				rt_rule_entry->rule.dst = tx_prop->tx[index].dst_pipe;
			}

			rt_rule_entry->rule.hdr_hdl = 0;
			rt_rule_entry->rule.hdr_proc_ctx_hdl = hdr_proc_ctx_hdl;
#ifdef FEATURE_IPA_V3
			rt_rule_entry->rule.hashable = true;
#endif
			memcpy(&rt_rule_entry->rule.attrib, &tx_prop->tx[index].attrib,
					sizeof(rt_rule_entry->rule.attrib));

			switch(peer_l2_hdr_type)
			{
			case IPA_HDR_L2_ETHERNET_II:
				rt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_MAC_DST_ADDR_ETHER_II;
				break;
			case IPA_HDR_L2_802_3:
				rt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_MAC_DST_ADDR_802_3;
				break;
			case IPA_HDR_L2_802_1Q:
				rt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_MAC_DST_ADDR_802_1Q;
				break;
			default:
				IPACM_LOG(IPACM_LOG_ERR, "unknown header type\n");
				res = IPACM_FAILURE;
				goto end;
			}
			memcpy(rt_rule_entry->rule.attrib.dst_mac_addr, mac,
					sizeof(rt_rule_entry->rule.attrib.dst_mac_addr));
			memset(rt_rule_entry->rule.attrib.dst_mac_addr_mask, 0xFF,
					sizeof(rt_rule_entry->rule.attrib.dst_mac_addr_mask));

			rt_rule_entry->rt_rule_hdl = rt_rule_hdl[rt_rule->num_rules];
			rt_rule->num_rules++;
		}
	}

	if(m_routing.ModifyRoutingRule(rt_rule) == false)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to modify routing rules.\n");
		res = IPACM_FAILURE;
		goto end;
	}
	if(m_routing.Commit(iptype) == false)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to commit routing rules.\n");
		res = IPACM_FAILURE;
		goto end;
	}
	IPACM_LOG(IPACM_LOG_INFO, "Modified routing rules successfully.\n");

end:
	free(rt_rule);
	return res;
}

int IPACM_Lan::eth_bridge_add_flt_rule(uint8_t *mac, uint32_t rt_tbl_hdl, ipa_ip_type iptype, uint32_t *flt_rule_hdl, uint16_t vlan_id)
{
	int len, res = IPACM_SUCCESS;
	struct ipa_flt_rule_add flt_rule_entry;
	struct ipa_ioc_add_flt_rule_after *pFilteringTable = NULL;

#ifdef FEATURE_IPA_V3
	if (rx_prop == NULL || tx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "No rx or tx properties registered for iface %s\n", dev_name);
		return IPACM_FAILURE;
	}

	IPACM_LOG(IPACM_LOG_INFO, "Received client MAC 0x%02x%02x%02x%02x%02x%02x.\n", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);

	len = sizeof(struct ipa_ioc_add_flt_rule_after) + sizeof(struct ipa_flt_rule_add);
	pFilteringTable = (struct ipa_ioc_add_flt_rule_after*)malloc(len);
	if (!pFilteringTable)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate ipa_ioc_add_flt_rule_after memory...\n");
		return IPACM_FAILURE;
	}
	memset(pFilteringTable, 0, len);

	/* add mac based rule*/
	pFilteringTable->commit = 1;
	pFilteringTable->ep = rx_prop->rx[0].src_pipe;
	pFilteringTable->ip = iptype;
	pFilteringTable->num_rules = 1;
	pFilteringTable->add_after_hdl = eth_bridge_flt_rule_offset[0][iptype];

	memset(&flt_rule_entry, 0, sizeof(flt_rule_entry));
	flt_rule_entry.at_rear = 1;

	flt_rule_entry.rule.retain_hdr = 0;
	flt_rule_entry.rule.to_uc = 0;
	flt_rule_entry.rule.action = IPA_PASS_TO_ROUTING;
	flt_rule_entry.rule.eq_attrib_type = 0;
	flt_rule_entry.rule.rt_tbl_hdl = rt_tbl_hdl;
	flt_rule_entry.rule.hashable = true;

	memcpy(&flt_rule_entry.rule.attrib, &rx_prop->rx[0].attrib, sizeof(flt_rule_entry.rule.attrib));
	switch(tx_prop->tx[0].hdr_l2_type)
	{
	case IPA_HDR_L2_ETHERNET_II:
		flt_rule_entry.rule.attrib.attrib_mask |= IPA_FLT_MAC_DST_ADDR_ETHER_II;
		break;
	case IPA_HDR_L2_802_3:
		flt_rule_entry.rule.attrib.attrib_mask |= IPA_FLT_MAC_DST_ADDR_802_3;
		break;
	case IPA_HDR_L2_802_1Q:
		flt_rule_entry.rule.attrib.attrib_mask |= IPA_FLT_MAC_DST_ADDR_802_1Q;
		break;
	default:
		IPACM_LOG(IPACM_LOG_ERR, "unknown header type\n");
		res = IPACM_FAILURE;
		goto end;
	}

	memcpy(flt_rule_entry.rule.attrib.dst_mac_addr, mac, sizeof(flt_rule_entry.rule.attrib.dst_mac_addr));
	memset(flt_rule_entry.rule.attrib.dst_mac_addr_mask, 0xFF, sizeof(flt_rule_entry.rule.attrib.dst_mac_addr_mask));

#ifdef FEATURE_VLAN_MPDN
	if((IPACM_Iface::ipacmcfg->iface_in_vlan_mode(dev_name)))
	{
		if(!vlan_id)
		{
			IPACM_LOG(IPACM_LOG_ERR, "got vlan id 0 for vlan iface %s\n", dev_name);
			res = IPACM_FAILURE;
			goto end;
		}
		flt_rule_entry.rule.attrib.attrib_mask |= IPA_FLT_VLAN_ID;
		flt_rule_entry.rule.attrib.vlan_id = vlan_id;
	}
	else if(vlan_id)
	{
		IPACM_LOG(IPACM_LOG_ERR, "vlan id is not 0 (%d) for non vlan iface %s!\n", vlan_id, dev_name);
	}
#endif //FEATURE_VLAN_MPDN

	memcpy(&(pFilteringTable->rules[0]), &flt_rule_entry, sizeof(flt_rule_entry));
	if (false == m_filtering.AddFilteringRuleAfter(pFilteringTable))
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to add client filtering rules.\n");
		res = IPACM_FAILURE;
		goto end;
	}
	*flt_rule_hdl = pFilteringTable->rules[0].flt_rule_hdl;

end:
	free(pFilteringTable);
#endif
	return res;
}

int IPACM_Lan::eth_bridge_del_flt_rule(uint32_t flt_rule_hdl, ipa_ip_type iptype)
{
	if(m_filtering.DeleteFilteringHdls(&flt_rule_hdl, iptype, 1) == false)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to delete the client specific flt rule.\n");
		return IPACM_FAILURE;
	}
	return IPACM_SUCCESS;
}

int IPACM_Lan::eth_bridge_del_rt_rule(uint32_t rt_rule_hdl, ipa_ip_type iptype)
{
	if(m_routing.DeleteRoutingHdl(rt_rule_hdl, iptype) == false)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to delete routing rule.\n");
		return IPACM_FAILURE;
	}
	return IPACM_SUCCESS;
}

/* delete header processing context */
int IPACM_Lan::eth_bridge_del_hdr_proc_ctx(uint32_t hdr_proc_ctx_hdl)
{
	if(m_header.DeleteHeaderProcCtx(hdr_proc_ctx_hdl) == false)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to delete hdr proc ctx.\n");
		return IPACM_FAILURE;
	}
	if (vlan_hdr_hdl != 0)
	{
		if(m_header.DeleteHeaderHdl(vlan_hdr_hdl) == false)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Failed to delete vlan hdr\n");
			return IPACM_FAILURE;
		}
		vlan_hdr_hdl = 0;
	}
	else
		IPACM_LOG(IPACM_LOG_WARN, "vlan hdr is invalid!\n");

	return IPACM_SUCCESS;
}

#if defined(FEATURE_L2TP) || defined(FEATURE_VLAN_MPDN)
/* check if the event is associated with vlan interface */
bool IPACM_Lan::is_vlan_event(char *event_iface_name)
{
	string eventInterfaceName(event_iface_name);
	/* expect full match from head eth0.10 = eth0 but mhi_eth0.10 != eth0 (and eth01.10 != eth0) */
	if (!is_iface_or_subiface_of(event_iface_name, dev_name)) {
		IPACM_LOG(IPACM_LOG_DEBUG, "dev_name %s is not a substring of event_iface_name %s\n", dev_name, event_iface_name);
		return false;
	}

	vector<string> tokens;
	string delimiter = ".", tmpName = eventInterfaceName;
	size_t pos = 0;
	while ((pos = tmpName.find(delimiter)) != std::string::npos) {
		string token = tmpName.substr(0, pos);
		tokens.emplace_back(token);
		tmpName.erase(0, pos + delimiter.length());
		IPACM_LOG(IPACM_LOG_DEBUG, "token = %s tmpName = %s\n", token.c_str(), tmpName.c_str());
	}
	IPACM_LOG(IPACM_LOG_DEBUG, "Insert last token tmpName = %s\n", tmpName.c_str());
	tokens.emplace_back(tmpName);

	IPACM_LOG(IPACM_LOG_DEBUG, "return value = %d\n", tokens.size() > 1 && !tokens.back().empty() && std::isdigit(tokens.back()[0]));
	/* For Dual NAD configuration Need to support vlan iface as eth0.connect with no digits at back,
	   As per macsec design vlan iface name should be end with digit as macsec physical iface can be
	   eth0.s0, so adding device mode check here. In future need to make it generic to support without
	   device mode */
	if(IPACM_Iface::ipacmcfg->ipacm_l2tp_enable || IPACM_Iface::ipacmcfg->ipacm_socksv5_enable)
		return tokens.size() > 1 && !tokens.back().empty();
	else
		return tokens.size() > 1 && !tokens.back().empty() && std::isdigit(tokens.back()[0]);
}
#ifdef FEATURE_L2TP
/* check if the event is associated with l2tp interface */
bool IPACM_Lan::is_l2tp_event(char *event_iface_name)
{
	if(event_iface_name == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Invalid input\n");
		return false;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "Self iface %s, event iface %s\n", dev_name, event_iface_name);
	if(strncmp(event_iface_name, "l2tp", 4) == 0)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "This is l2tp event.\n");
		return true;
	}
	return false;
}
#endif //#ifdef FEATURE_L2TP
#endif //defined(FEATURE_L2TP) || defined(FEATURE_VLAN_MPDN)
#ifdef FEATURE_L2TP
/* add l2tp rt rule for l2tp client */
int IPACM_Lan::add_l2tp_rt_rule(ipa_ip_type iptype, uint8_t *dst_mac, ipa_hdr_l2_type peer_l2_hdr_type,
	uint32_t l2tp_session_id, uint32_t vlan_id, uint8_t *vlan_client_mac, uint32_t *vlan_iface_ipv6_addr,
	uint32_t *vlan_client_ipv6_addr, uint32_t *first_pass_hdr_hdl, uint32_t *first_pass_hdr_proc_ctx_hdl,
	uint32_t *second_pass_hdr_hdl, int *num_rt_hdl, uint32_t *first_pass_rt_rule_hdl, uint32_t *second_pass_rt_rule_hdl)
{
	int i, size, position;
	uint32_t vlan_iface_ipv6_addr_network[4], vlan_client_ipv6_addr_network[4];
	ipa_ioc_add_hdr *hdr_table;
	ipa_hdr_add *hdr;
	ipa_ioc_add_hdr_proc_ctx *hdr_proc_ctx_table;
	ipa_hdr_proc_ctx_add *hdr_proc_ctx;
	ipa_ioc_add_rt_rule* rt_rule_table;
	ipa_rt_rule_add *rt_rule;
	ipa_ioc_copy_hdr copy_hdr;

	if(tx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "No tx prop.\n");
		return IPACM_FAILURE;
	}

	/* =========== install first pass hdr template (IPv6 + L2TP + inner ETH header = 62 bytes) ============= */
	if(*first_pass_hdr_hdl != 0)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "First pass hdr template was added before.\n");
	}
	else
	{
		size = sizeof(ipa_ioc_add_hdr) + sizeof(ipa_hdr_add);
		hdr_table = (ipa_ioc_add_hdr*)malloc(size);
		if(hdr_table == NULL)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate memory.\n");
			return IPACM_FAILURE;
		}
		memset(hdr_table, 0, size);

		hdr_table->commit = 1;
		hdr_table->num_hdrs = 1;
		hdr = &hdr_table->hdr[0];

		if(iptype == IPA_IP_v4)
		{
			snprintf(hdr->name, sizeof(hdr->name), "vlan_%d_l2tp_%d_v4", vlan_id, l2tp_session_id);
		}
		else
		{
			snprintf(hdr->name, sizeof(hdr->name), "vlan_%d_l2tp_%d_v6", vlan_id, l2tp_session_id);
		}
		hdr->hdr_len = 62;
		hdr->type = IPA_HDR_L2_ETHERNET_II;
		hdr->is_partial = 0;

		hdr->hdr[0] = 0x60;	/* version */
		hdr->hdr[6] = 0x73; /* next header = L2TP */
		hdr->hdr[7] = 0x40; /* hop limit = 64 */
		for(i = 0; i < 4; i++)
		{
			vlan_iface_ipv6_addr_network[i] = htonl(vlan_iface_ipv6_addr[i]);
			vlan_client_ipv6_addr_network[i] = htonl(vlan_client_ipv6_addr[i]);
		}
		memcpy(hdr->hdr + 8, vlan_iface_ipv6_addr_network, 16); /* source IPv6 addr */
		memcpy(hdr->hdr + 24, vlan_client_ipv6_addr_network, 16); /* dest IPv6 addr */
		hdr->hdr[43] = (uint8_t)(l2tp_session_id & 0xFF); /* l2tp header */
		hdr->hdr[42] = (uint8_t)(l2tp_session_id >> 8 & 0xFF);
		hdr->hdr[41] = (uint8_t)(l2tp_session_id >> 16 & 0xFF);
		hdr->hdr[40] = (uint8_t)(l2tp_session_id >> 24 & 0xFF);

		if(m_header.AddHeader(hdr_table) == false)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Failed to add hdr with status: %d\n", hdr_table->hdr[0].status);
			free(hdr_table);
			return IPACM_FAILURE;
		}
		*first_pass_hdr_hdl = hdr_table->hdr[0].hdr_hdl;
		IPACM_LOG(IPACM_LOG_DEBUG, "Installed first pass hdr: hdl %d\n", *first_pass_hdr_hdl);
		free(hdr_table);
	}

	/* =========== install first pass hdr proc ctx (populate src/dst MAC and Ether type) ============= */
	size = sizeof(ipa_ioc_add_hdr_proc_ctx) + sizeof(ipa_hdr_proc_ctx_add);
	hdr_proc_ctx_table = (ipa_ioc_add_hdr_proc_ctx*)malloc(size);
	if(hdr_proc_ctx_table == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate memory.\n");
		return IPACM_FAILURE;
	}
	memset(hdr_proc_ctx_table, 0, size);

	hdr_proc_ctx_table->commit = 1;
	hdr_proc_ctx_table->num_proc_ctxs = 1;
	hdr_proc_ctx = &hdr_proc_ctx_table->proc_ctx[0];

	hdr_proc_ctx->type = IPA_HDR_PROC_L2TP_HEADER_ADD;
	hdr_proc_ctx->hdr_hdl = *first_pass_hdr_hdl;
	hdr_proc_ctx->l2tp_params.hdr_add_param.eth_hdr_retained = 1;
	hdr_proc_ctx->l2tp_params.hdr_add_param.input_ip_version = iptype;
	hdr_proc_ctx->l2tp_params.hdr_add_param.output_ip_version = IPA_IP_v6;
	if(m_header.AddHeaderProcCtx(hdr_proc_ctx_table) == false)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to add hdr proc ctx with status: %d\n", hdr_proc_ctx_table->proc_ctx[0].status);
		free(hdr_proc_ctx_table);
		return IPACM_FAILURE;
	}
	*first_pass_hdr_proc_ctx_hdl = hdr_proc_ctx_table->proc_ctx[0].proc_ctx_hdl;
	IPACM_LOG(IPACM_LOG_INFO, "Installed first pass hdr proc ctx: hdl %d\n", *first_pass_hdr_proc_ctx_hdl);
	free(hdr_proc_ctx_table);

	/* =========== install first pass rt rules (match dst MAC then doing UCP) ============= */
	*num_rt_hdl = each_client_rt_rule_count[iptype];
	size = sizeof(ipa_ioc_add_rt_rule) + (*num_rt_hdl) * sizeof(ipa_rt_rule_add);
	rt_rule_table = (ipa_ioc_add_rt_rule*)malloc(size);
	if (rt_rule_table == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate memory.\n");
		return IPACM_FAILURE;
	}
	memset(rt_rule_table, 0, size);

	rt_rule_table->commit = 1;
	rt_rule_table->ip = iptype;
	rt_rule_table->num_rules = *num_rt_hdl;
	snprintf(rt_rule_table->rt_tbl_name, sizeof(rt_rule_table->rt_tbl_name), "l2tp");
	rt_rule_table->rt_tbl_name[IPA_RESOURCE_NAME_MAX-1] = 0;

	position = 0;
	for(i = 0; i < iface_query->num_tx_props; i++)
	{
		if(tx_prop->tx[i].ip == iptype)
		{
			if(position >= *num_rt_hdl || position >= MAX_NUM_PROP)
			{
				IPACM_LOG(IPACM_LOG_ERR, "Number of routing rules already exceeds limit.\n");
				free(rt_rule_table);
				return IPACM_FAILURE;
			}

			rt_rule = &rt_rule_table->rules[position];
			rt_rule->at_rear = false;
			rt_rule->status = -1;
			rt_rule->rt_rule_hdl = -1;
			rt_rule->rule.hashable = false;	//WLAN->ETH direction rules are set to non-hashable to keep consistent with the other direction
			rt_rule->rule.hdr_hdl = 0;
			rt_rule->rule.hdr_proc_ctx_hdl = *first_pass_hdr_proc_ctx_hdl;
			rt_rule->rule.dst = IPA_CLIENT_DUMMY_CONS;

			memcpy(&rt_rule->rule.attrib, &tx_prop->tx[i].attrib, sizeof(rt_rule->rule.attrib));
			if(peer_l2_hdr_type == IPA_HDR_L2_ETHERNET_II)
				rt_rule->rule.attrib.attrib_mask |= IPA_FLT_MAC_DST_ADDR_ETHER_II;
			else
				rt_rule->rule.attrib.attrib_mask |= IPA_FLT_MAC_DST_ADDR_802_3;
			memcpy(rt_rule->rule.attrib.dst_mac_addr, dst_mac, sizeof(rt_rule->rule.attrib.dst_mac_addr));
			memset(rt_rule->rule.attrib.dst_mac_addr_mask, 0xFF, sizeof(rt_rule->rule.attrib.dst_mac_addr_mask));
			position++;
		}
	}
	if(m_routing.AddRoutingRule(rt_rule_table) == false)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to add first pass rt rules.\n");
		free(rt_rule_table);
		return IPACM_FAILURE;
	}
	for(i = 0; i < position; i++)
	{
		first_pass_rt_rule_hdl[i] = rt_rule_table->rules[i].rt_rule_hdl;
	}
	free(rt_rule_table);

	/* =========== install second pass hdr (Ethernet header with L2TP tag = 18 bytes) ============= */
	if(*second_pass_hdr_hdl != 0)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "Second pass hdr was added before.\n");
	}
	else
	{
		size = sizeof(ipa_ioc_add_hdr) + sizeof(ipa_hdr_add);
		hdr_table = (ipa_ioc_add_hdr*)malloc(size);
		if(hdr_table == NULL)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate memory.\n");
			return IPACM_FAILURE;
		}
		memset(hdr_table, 0, size);

		hdr_table->commit = 1;
		hdr_table->num_hdrs = 1;
		hdr = &hdr_table->hdr[0];

		if(iptype == IPA_IP_v4)
		{
			snprintf(hdr->name, sizeof(hdr->name), "vlan_%d_v4", vlan_id);
		}
		else
		{
			snprintf(hdr->name, sizeof(hdr->name), "vlan_%d_v6", vlan_id);
		}
		hdr->type = IPA_HDR_L2_ETHERNET_II;
		hdr->is_partial = 0;
		for(i = 0; i < tx_prop->num_tx_props; i++)
		{
			if(tx_prop->tx[i].ip == IPA_IP_v6)
			{
				memset(&copy_hdr, 0, sizeof(copy_hdr));
				strlcpy(copy_hdr.name, tx_prop->tx[i].hdr_name,
					sizeof(copy_hdr.name));
				IPACM_LOG(IPACM_LOG_DEBUG, "Header name: %s in tx:%d\n", copy_hdr.name, i);
				if(m_header.CopyHeader(&copy_hdr) == false)
				{
					IPACM_LOG(IPACM_LOG_ERR, "Failed to get partial header.\n");
					free(hdr_table);
					return IPACM_FAILURE;
				}
				IPACM_LOG(IPACM_LOG_DEBUG, "Header length: %d\n", copy_hdr.hdr_len);
				hdr->hdr_len = copy_hdr.hdr_len;
				memcpy(hdr->hdr, copy_hdr.hdr, hdr->hdr_len);
				break;
			}
		}
		/* copy vlan client mac */
		memcpy(hdr->hdr + hdr->hdr_len - 18, vlan_client_mac, 6);
		hdr->hdr[hdr->hdr_len - 3] = (uint8_t)vlan_id & 0xFF;
		hdr->hdr[hdr->hdr_len - 4] = (uint8_t)(vlan_id >> 8) & 0xFF;

		if(m_header.AddHeader(hdr_table) == false)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Failed to add hdr with status: %d\n", hdr->status);
			free(hdr_table);
			return IPACM_FAILURE;
		}
		*second_pass_hdr_hdl = hdr->hdr_hdl;
		IPACM_LOG(IPACM_LOG_INFO, "Installed second pass hdr: hdl %d\n", *second_pass_hdr_hdl);
		free(hdr_table);
	}

	/* =========== install second pass rt rules (match VLAN interface IPv6 address at dst client side) ============= */
	if(second_pass_rt_rule_hdl[0] != 0)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "Second pass rt rule was added before, return.\n");
		return IPACM_SUCCESS;
	}

	*num_rt_hdl = each_client_rt_rule_count[IPA_IP_v6];
	size = sizeof(ipa_ioc_add_rt_rule) + (*num_rt_hdl) * sizeof(ipa_rt_rule_add);
	rt_rule_table = (ipa_ioc_add_rt_rule*)malloc(size);
	if (rt_rule_table == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate memory.\n");
		return IPACM_FAILURE;
	}
	memset(rt_rule_table, 0, size);

	rt_rule_table->commit = 1;
	rt_rule_table->ip = IPA_IP_v6;
	rt_rule_table->num_rules = *num_rt_hdl;
	snprintf(rt_rule_table->rt_tbl_name, sizeof(rt_rule_table->rt_tbl_name), "l2tp");
	rt_rule_table->rt_tbl_name[IPA_RESOURCE_NAME_MAX-1] = 0;

	position = 0;
	for(i = 0; i < iface_query->num_tx_props; i++)
	{
		if(tx_prop->tx[i].ip == IPA_IP_v6)
		{
			if(position >= *num_rt_hdl || position >= MAX_NUM_PROP)
			{
				IPACM_LOG(IPACM_LOG_ERR, "Number of routing rules already exceeds limit.\n");
				free(rt_rule_table);
				return IPACM_FAILURE;
			}

			rt_rule = &rt_rule_table->rules[position];
			rt_rule->at_rear = false;
			rt_rule->status = -1;
			rt_rule->rt_rule_hdl = -1;
			rt_rule->rule.hashable = false;	//WLAN->ETH direction rules are set to non-hashable to keep consistent with the other direction
			rt_rule->rule.hdr_hdl = *second_pass_hdr_hdl;
			rt_rule->rule.hdr_proc_ctx_hdl = 0;
			rt_rule->rule.dst = tx_prop->tx[i].dst_pipe;

			memcpy(&rt_rule->rule.attrib, &tx_prop->tx[i].attrib, sizeof(rt_rule->rule.attrib));
			rt_rule->rule.attrib.attrib_mask |= IPA_FLT_DST_ADDR;
			memcpy(rt_rule->rule.attrib.u.v6.dst_addr, vlan_client_ipv6_addr,
				sizeof(rt_rule->rule.attrib.u.v6.dst_addr));
			memset(rt_rule->rule.attrib.u.v6.dst_addr_mask, 0xFF, sizeof(rt_rule->rule.attrib.u.v6.dst_addr_mask));
			position++;
		}
	}
	if(m_routing.AddRoutingRule(rt_rule_table) == false)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to add second pass rt rules.\n");
		free(rt_rule_table);
		return IPACM_FAILURE;
	}
	for(i = 0; i < position; i++)
	{
		second_pass_rt_rule_hdl[i] = rt_rule_table->rules[i].rt_rule_hdl;
	}
	free(rt_rule_table);

	return IPACM_SUCCESS;
}

/* delete l2tp rt rule for l2tp client */
int IPACM_Lan::del_l2tp_rt_rule(ipa_ip_type iptype, uint32_t first_pass_hdr_hdl, uint32_t first_pass_hdr_proc_ctx_hdl,
	uint32_t second_pass_hdr_hdl, int num_rt_hdl, uint32_t *first_pass_rt_rule_hdl, uint32_t *second_pass_rt_rule_hdl)
{
	int i;

	if(num_rt_hdl < 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Invalid num rt rule: %d\n", num_rt_hdl);
		return IPACM_FAILURE;
	}

	for(i = 0; i < num_rt_hdl; i++)
	{
		if(first_pass_rt_rule_hdl != NULL)
		{
			if(m_routing.DeleteRoutingHdl(first_pass_rt_rule_hdl[i], iptype) == false)
			{
				return IPACM_FAILURE;
			}
		}
		if(second_pass_rt_rule_hdl != NULL)
		{
			if(m_routing.DeleteRoutingHdl(second_pass_rt_rule_hdl[i], IPA_IP_v6) == false)
			{
				return IPACM_FAILURE;
			}
		}
	}

	if(first_pass_hdr_proc_ctx_hdl != 0)
	{
		if(m_header.DeleteHeaderProcCtx(first_pass_hdr_proc_ctx_hdl) == false)
		{
			return IPACM_FAILURE;
		}
	}

	if(first_pass_hdr_hdl != 0)
	{
		if(m_header.DeleteHeaderHdl(first_pass_hdr_hdl) == false)
		{
			return IPACM_FAILURE;
		}
	}
	if(second_pass_hdr_hdl != 0)
	{
		if(m_header.DeleteHeaderHdl(second_pass_hdr_hdl) == false)
		{
			return IPACM_FAILURE;
		}
	}

	return IPACM_SUCCESS;
}

/* add l2tp rt rule for non l2tp client */
int IPACM_Lan::add_l2tp_rt_rule(ipa_ip_type iptype, uint8_t *dst_mac, uint32_t *hdr_proc_ctx_hdl,
	int *num_rt_hdl, uint32_t *rt_rule_hdl)
{
	int i, size, position;
	ipa_ioc_add_hdr_proc_ctx *hdr_proc_ctx_table;
	ipa_hdr_proc_ctx_add *hdr_proc_ctx;
	ipa_ioc_add_rt_rule* rt_rule_table;
	ipa_rt_rule_add *rt_rule;
	ipa_ioc_get_hdr hdr;

	if(tx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "No tx prop.\n");
		return IPACM_FAILURE;
	}

	memset(&hdr, 0, sizeof(hdr));
	for(i = 0; i < tx_prop->num_tx_props; i++)
	{
		if(tx_prop->tx[i].ip == iptype)
		{
			strlcpy(hdr.name, tx_prop->tx[i].hdr_name,
				sizeof(hdr.name));
			break;
		}
	}
	if(m_header.GetHeaderHandle(&hdr) == false)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to get template hdr hdl.\n");
		return IPACM_FAILURE;
	}

	/* =========== install hdr proc ctx (uc needs to remove IPv6 + L2TP + inner ETH header = 62 bytes) ============= */
	if(*hdr_proc_ctx_hdl != 0)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "Hdr proc ctx was added before.\n");
	}
	else
	{
		size = sizeof(ipa_ioc_add_hdr_proc_ctx) + sizeof(ipa_hdr_proc_ctx_add);
		hdr_proc_ctx_table = (ipa_ioc_add_hdr_proc_ctx*)malloc(size);
		if(hdr_proc_ctx_table == NULL)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate memory.\n");
			return IPACM_FAILURE;
		}
		memset(hdr_proc_ctx_table, 0, size);

		hdr_proc_ctx_table->commit = 1;
		hdr_proc_ctx_table->num_proc_ctxs = 1;
		hdr_proc_ctx = &hdr_proc_ctx_table->proc_ctx[0];

		hdr_proc_ctx->type = IPA_HDR_PROC_L2TP_HEADER_REMOVE;
		hdr_proc_ctx->hdr_hdl = hdr.hdl;
		hdr_proc_ctx->l2tp_params.hdr_remove_param.hdr_len_remove = 62;
		hdr_proc_ctx->l2tp_params.hdr_remove_param.eth_hdr_retained = 1;
		hdr_proc_ctx->l2tp_params.is_dst_pipe_valid = 1;
		hdr_proc_ctx->l2tp_params.dst_pipe = tx_prop->tx[0].dst_pipe;
		IPACM_LOG(IPACM_LOG_DEBUG, "Header_remove: hdr len %d, hdr retained %d, dst client: %d\n",
			hdr_proc_ctx->l2tp_params.hdr_remove_param.hdr_len_remove,
			hdr_proc_ctx->l2tp_params.hdr_remove_param.eth_hdr_retained,
			hdr_proc_ctx->l2tp_params.dst_pipe);
		if(m_header.AddHeaderProcCtx(hdr_proc_ctx_table) == false)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Failed to add hdr proc ctx with status: %d\n", hdr_proc_ctx_table->proc_ctx[0].status);
			free(hdr_proc_ctx_table);
			return IPACM_FAILURE;
		}
		*hdr_proc_ctx_hdl = hdr_proc_ctx_table->proc_ctx[0].proc_ctx_hdl;
		IPACM_LOG(IPACM_LOG_INFO, "Installed hdr proc ctx: hdl %d\n", *hdr_proc_ctx_hdl);
		free(hdr_proc_ctx_table);
	}

	/* =========== install rt rules (match dst MAC within 62 bytes header) ============= */
	*num_rt_hdl = each_client_rt_rule_count[iptype];
	size = sizeof(ipa_ioc_add_rt_rule) + (*num_rt_hdl) * sizeof(ipa_rt_rule_add);
	rt_rule_table = (ipa_ioc_add_rt_rule*)malloc(size);
	if (rt_rule_table == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate memory.\n");
		return IPACM_FAILURE;
	}
	memset(rt_rule_table, 0, size);

	rt_rule_table->commit = 1;
	rt_rule_table->ip = iptype;
	rt_rule_table->num_rules = *num_rt_hdl;
	snprintf(rt_rule_table->rt_tbl_name, sizeof(rt_rule_table->rt_tbl_name), "l2tp");
	rt_rule_table->rt_tbl_name[IPA_RESOURCE_NAME_MAX-1] = 0;

	position = 0;
	for(i = 0; i < iface_query->num_tx_props; i++)
	{
		if(tx_prop->tx[i].ip == iptype)
		{
			if(position >= *num_rt_hdl || position >= MAX_NUM_PROP)
			{
				IPACM_LOG(IPACM_LOG_ERR, "Number of routing rules already exceeds limit.\n");
				free(rt_rule_table);
				return IPACM_FAILURE;
			}

			rt_rule = &rt_rule_table->rules[position];
			rt_rule->at_rear = false;
			rt_rule->status = -1;
			rt_rule->rt_rule_hdl = -1;
			rt_rule->rule.hashable = false;	//ETH->WLAN direction rules need to be non-hashable due to encapsulation

			rt_rule->rule.hdr_hdl = 0;
			rt_rule->rule.hdr_proc_ctx_hdl = *hdr_proc_ctx_hdl;
			rt_rule->rule.dst = tx_prop->tx[i].dst_pipe;

			memcpy(&rt_rule->rule.attrib, &tx_prop->tx[i].attrib, sizeof(rt_rule->rule.attrib));

			rt_rule->rule.attrib.attrib_mask |= IPA_FLT_MAC_DST_ADDR_L2TP;
			memset(rt_rule->rule.attrib.dst_mac_addr_mask, 0xFF, sizeof(rt_rule->rule.attrib.dst_mac_addr_mask));
			memcpy(rt_rule->rule.attrib.dst_mac_addr, dst_mac, sizeof(rt_rule->rule.attrib.dst_mac_addr));

			position++;
		}
	}
	if(m_routing.AddRoutingRule(rt_rule_table) == false)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to add first pass rt rules.\n");
		free(rt_rule_table);
		return IPACM_FAILURE;
	}
	for(i = 0; i < position; i++)
		rt_rule_hdl[i] = rt_rule_table->rules[i].rt_rule_hdl;

	free(rt_rule_table);
	return IPACM_SUCCESS;
}

int IPACM_Lan::del_l2tp_rt_rule(ipa_ip_type iptype, int num_rt_hdl, uint32_t *rt_rule_hdl)
{
	int i;

	if(num_rt_hdl < 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Invalid num rt rule: %d\n", num_rt_hdl);
		return IPACM_FAILURE;
	}

	for(i = 0; i < num_rt_hdl; i++)
	{
		if(m_routing.DeleteRoutingHdl(rt_rule_hdl[i], iptype) == false)
		{
			return IPACM_FAILURE;
		}
	}

	return IPACM_SUCCESS;
}

/* add l2tp flt rule on l2tp interface */
int IPACM_Lan::add_l2tp_flt_rule(uint8_t *dst_mac, uint32_t *flt_rule_hdl)
{
	int len;
	int fd_ipa;
	struct ipa_flt_rule_add flt_rule_entry;
	struct ipa_ioc_add_flt_rule_after *pFilteringTable = NULL;
	ipa_ioc_get_rt_tbl rt_tbl;

#ifdef FEATURE_IPA_V3
	if (rx_prop == NULL || tx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "No rx or tx properties registered for iface %s\n", dev_name);
		return IPACM_FAILURE;
	}

	len = sizeof(struct ipa_ioc_add_flt_rule_after) + sizeof(struct ipa_flt_rule_add);
	pFilteringTable = (struct ipa_ioc_add_flt_rule_after*)malloc(len);
	if (!pFilteringTable)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate ipa_ioc_add_flt_rule_after memory...\n");
		return IPACM_FAILURE;
	}
	memset(pFilteringTable, 0, len);

	pFilteringTable->commit = 1;
	pFilteringTable->ep = rx_prop->rx[0].src_pipe;
	pFilteringTable->ip = IPA_IP_v6;
	pFilteringTable->num_rules = 1;
	pFilteringTable->add_after_hdl = eth_bridge_flt_rule_offset[0][IPA_IP_v6];

	fd_ipa = open(IPA_DEVICE_NAME, O_RDWR);
	if(fd_ipa == 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to open %s\n",IPA_DEVICE_NAME);
		free(pFilteringTable);
		return IPACM_FAILURE;
	}

	rt_tbl.ip = IPA_IP_v6;
	snprintf(rt_tbl.name, sizeof(rt_tbl.name), "l2tp");
	rt_tbl.name[IPA_RESOURCE_NAME_MAX-1] = '\0';
	IPACM_LOG(IPACM_LOG_DEBUG, "This flt rule points to rt tbl %s.\n", rt_tbl.name);
	if(m_routing.GetRoutingTable(&rt_tbl) == false)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to get routing table from name\n");
		free(pFilteringTable);
		close(fd_ipa);
		return IPACM_FAILURE;
	}

	memset(&flt_rule_entry, 0, sizeof(flt_rule_entry));
	flt_rule_entry.at_rear = 1;

	flt_rule_entry.rule.retain_hdr = 0;
	flt_rule_entry.rule.to_uc = 0;
	flt_rule_entry.rule.action = IPA_PASS_TO_ROUTING;
	flt_rule_entry.rule.eq_attrib_type = 0;
	flt_rule_entry.rule.rt_tbl_hdl = rt_tbl.hdl;
	flt_rule_entry.rule.hashable = false;	//ETH->WLAN direction rules need to be non-hashable due to encapsulation

	memcpy(&flt_rule_entry.rule.attrib, &rx_prop->rx[0].attrib, sizeof(flt_rule_entry.rule.attrib));

	/* flt rule is matching dst MAC within 62 bytes header */
	flt_rule_entry.rule.attrib.attrib_mask |= IPA_FLT_MAC_DST_ADDR_L2TP;
	memset(flt_rule_entry.rule.attrib.dst_mac_addr_mask, 0xFF, sizeof(flt_rule_entry.rule.attrib.dst_mac_addr_mask));
	memcpy(flt_rule_entry.rule.attrib.dst_mac_addr, dst_mac, sizeof(flt_rule_entry.rule.attrib.dst_mac_addr));

	memcpy(&(pFilteringTable->rules[0]), &flt_rule_entry, sizeof(flt_rule_entry));
	if(m_filtering.AddFilteringRuleAfter(pFilteringTable) == false)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to add client filtering rules.\n");
		free(pFilteringTable);
		close(fd_ipa);
		return IPACM_FAILURE;
	}
	*flt_rule_hdl = pFilteringTable->rules[0].flt_rule_hdl;

	free(pFilteringTable);
	close(fd_ipa);
#endif
	return IPACM_SUCCESS;
}

/* delete l2tp flt rule on l2tp interface */
int IPACM_Lan::del_l2tp_flt_rule(uint32_t flt_rule_hdl)
{
	if(m_filtering.DeleteFilteringHdls(&(flt_rule_hdl), IPA_IP_v6, 1) == false)
	{
		return IPACM_FAILURE;
	}
	return IPACM_SUCCESS;
}

/* add l2tp flt rule on non l2tp interface */
int IPACM_Lan::add_l2tp_flt_rule(ipa_ip_type iptype, uint8_t *dst_mac, uint32_t *vlan_client_ipv6_addr,
	uint32_t *first_pass_flt_rule_hdl, uint32_t *second_pass_flt_rule_hdl)
{
	int len;
	struct ipa_flt_rule_add flt_rule_entry;
	struct ipa_ioc_add_flt_rule_after *pFilteringTable = NULL;
	ipa_ioc_get_rt_tbl rt_tbl;

#ifdef FEATURE_IPA_V3
	if (rx_prop == NULL || tx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "No rx or tx properties registered for iface %s\n", dev_name);
		return IPACM_FAILURE;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "Dst client MAC 0x%02x%02x%02x%02x%02x%02x.\n", dst_mac[0], dst_mac[1],
		dst_mac[2], dst_mac[3], dst_mac[4], dst_mac[5]);

	len = sizeof(struct ipa_ioc_add_flt_rule_after) + sizeof(struct ipa_flt_rule_add);
	pFilteringTable = (struct ipa_ioc_add_flt_rule_after*)malloc(len);
	if (!pFilteringTable)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate ipa_ioc_add_flt_rule_after memory...\n");
		return IPACM_FAILURE;
	}
	memset(pFilteringTable, 0, len);

	pFilteringTable->commit = 1;
	pFilteringTable->ep = rx_prop->rx[0].src_pipe;
	pFilteringTable->ip = iptype;
	pFilteringTable->num_rules = 1;
	pFilteringTable->add_after_hdl = eth_bridge_flt_rule_offset[0][iptype];

	/* =========== add first pass flt rule (match dst MAC) ============= */
	rt_tbl.ip = iptype;
	snprintf(rt_tbl.name, sizeof(rt_tbl.name), "l2tp");
	IPACM_LOG(IPACM_LOG_DEBUG, "This flt rule points to rt tbl %s.\n", rt_tbl.name);

	if(m_routing.GetRoutingTable(&rt_tbl) == false)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to get routing table.\n");
		free(pFilteringTable);
		return IPACM_FAILURE;
	}

	memset(&flt_rule_entry, 0, sizeof(flt_rule_entry));
	flt_rule_entry.at_rear = 1;

	flt_rule_entry.rule.retain_hdr = 0;
	flt_rule_entry.rule.to_uc = 0;
	flt_rule_entry.rule.action = IPA_PASS_TO_ROUTING;
	flt_rule_entry.rule.eq_attrib_type = 0;
	flt_rule_entry.rule.rt_tbl_hdl = rt_tbl.hdl;
	flt_rule_entry.rule.hashable = false;	//WLAN->ETH direction rules are set to non-hashable to keep consistent with the other direction

	memcpy(&flt_rule_entry.rule.attrib, &rx_prop->rx[0].attrib, sizeof(flt_rule_entry.rule.attrib));
	if(tx_prop->tx[0].hdr_l2_type == IPA_HDR_L2_ETHERNET_II)
	{
		flt_rule_entry.rule.attrib.attrib_mask |= IPA_FLT_MAC_DST_ADDR_ETHER_II;
	}
	else
	{
		flt_rule_entry.rule.attrib.attrib_mask |= IPA_FLT_MAC_DST_ADDR_802_3;
	}

	memcpy(flt_rule_entry.rule.attrib.dst_mac_addr, dst_mac, sizeof(flt_rule_entry.rule.attrib.dst_mac_addr));
	memset(flt_rule_entry.rule.attrib.dst_mac_addr_mask, 0xFF, sizeof(flt_rule_entry.rule.attrib.dst_mac_addr_mask));

	memcpy(&(pFilteringTable->rules[0]), &flt_rule_entry, sizeof(flt_rule_entry));
	if (false == m_filtering.AddFilteringRuleAfter(pFilteringTable))
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to add first pass filtering rules.\n");
		free(pFilteringTable);
		return IPACM_FAILURE;
	}
	*first_pass_flt_rule_hdl = pFilteringTable->rules[0].flt_rule_hdl;

	/* =========== add second pass flt rule (match VLAN interface IPv6 address at client side) ============= */
	if(*second_pass_flt_rule_hdl != 0)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "Second pass flt rule was added before, return.\n");
		free(pFilteringTable);
		return IPACM_SUCCESS;
	}

	rt_tbl.ip = IPA_IP_v6;
	snprintf(rt_tbl.name, sizeof(rt_tbl.name), "l2tp");
	IPACM_LOG(IPACM_LOG_DEBUG, "This flt rule points to rt tbl %s.\n", rt_tbl.name);

	if(m_routing.GetRoutingTable(&rt_tbl) == false)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to get routing table.\n");
		return IPACM_FAILURE;
	}

	pFilteringTable->ip = IPA_IP_v6;
	pFilteringTable->add_after_hdl = eth_bridge_flt_rule_offset[0][IPA_IP_v6];

	memset(&flt_rule_entry, 0, sizeof(flt_rule_entry));
	flt_rule_entry.at_rear = 1;

	flt_rule_entry.rule.retain_hdr = 0;
	flt_rule_entry.rule.to_uc = 0;
	flt_rule_entry.rule.action = IPA_PASS_TO_ROUTING;
	flt_rule_entry.rule.eq_attrib_type = 0;
	flt_rule_entry.rule.rt_tbl_hdl = rt_tbl.hdl;
	flt_rule_entry.rule.hashable = false;	//WLAN->ETH direction rules are set to non-hashable to keep consistent with the other direction

	memcpy(&flt_rule_entry.rule.attrib, &rx_prop->rx[0].attrib, sizeof(flt_rule_entry.rule.attrib));
	flt_rule_entry.rule.attrib.attrib_mask = IPA_FLT_DST_ADDR;

	memcpy(flt_rule_entry.rule.attrib.u.v6.dst_addr, vlan_client_ipv6_addr, sizeof(flt_rule_entry.rule.attrib.u.v6.dst_addr));
	memset(flt_rule_entry.rule.attrib.u.v6.dst_addr_mask, 0xFF, sizeof(flt_rule_entry.rule.attrib.u.v6.dst_addr_mask));

	memcpy(&(pFilteringTable->rules[0]), &flt_rule_entry, sizeof(flt_rule_entry));
	if (false == m_filtering.AddFilteringRuleAfter(pFilteringTable))
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to add client filtering rules.\n");
		free(pFilteringTable);
		return IPACM_FAILURE;
	}
	*second_pass_flt_rule_hdl = pFilteringTable->rules[0].flt_rule_hdl;

	free(pFilteringTable);
#endif
	return IPACM_SUCCESS;
}

/* delete l2tp flt rule on non l2tp interface */
int IPACM_Lan::del_l2tp_flt_rule(ipa_ip_type iptype, uint32_t first_pass_flt_rule_hdl, uint32_t second_pass_flt_rule_hdl)
{
	if (first_pass_flt_rule_hdl != 0)
	{
		if(m_filtering.DeleteFilteringHdls(&first_pass_flt_rule_hdl, iptype, 1) == false)
		{
			return IPACM_FAILURE;
		}
	}

	if(second_pass_flt_rule_hdl != 0)
	{
		if(m_filtering.DeleteFilteringHdls(&second_pass_flt_rule_hdl, iptype, 1) == false)
		{
			return IPACM_FAILURE;
		}
	}

	return IPACM_SUCCESS;
}

#ifdef IPA_L2TP_TUNNEL_UDP
/* add l2tp rt rule for l2tp client */
int IPACM_Lan::add_l2tp_udp_rt_rule(ipa_ip_type iptype, uint8_t *dst_mac, ipa_hdr_l2_type peer_l2_hdr_type,
	ipa_l2tp_tunnel_type tunnel_type, uint32_t l2tp_session_id, uint16_t src_port, uint16_t dst_port,
	uint32_t vlan_id, uint8_t *vlan_client_mac, uint32_t *vlan_iface_ipv6_addr,
	uint32_t *vlan_client_ipv6_addr, uint32_t *hdr_hdl, uint32_t *hdr_proc_ctx_hdl, int *num_rt_hdl,
	uint32_t *rt_rule_hdl)
{
	int i, size, position;
	uint32_t vlan_iface_ipv6_addr_network[4], vlan_client_ipv6_addr_network[4];
	ipa_ioc_add_hdr *hdr_table;
	ipa_hdr_add *hdr;
	ipa_ioc_add_hdr_proc_ctx *hdr_proc_ctx_table;
	ipa_hdr_proc_ctx_add *hdr_proc_ctx;
	ipa_ioc_add_rt_rule* rt_rule_table;
	ipa_rt_rule_add *rt_rule;
	ipa_ioc_copy_hdr copy_hdr;

	if(tx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "No tx prop.\n");
		return IPACM_FAILURE;
	}

/* =========== install hdr template (Outer VLAN Header(18) + IPv6(40) + UDP(8) + L2TP(16) + inner ETH header(14) = 96 bytes) ============= */
	size = sizeof(ipa_ioc_add_hdr) + sizeof(ipa_hdr_add);
	hdr_table = (ipa_ioc_add_hdr*)malloc(size);
	if(hdr_table == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate memory.\n");
		return IPACM_FAILURE;
	}
	memset(hdr_table, 0, size);

	hdr_table->commit = 1;
	hdr_table->num_hdrs = 1;
	hdr = &hdr_table->hdr[0];

	if(iptype == IPA_IP_v4)
	{
		snprintf(hdr->name, sizeof(hdr->name), "vlan_%d_l2tp_%d_v4", vlan_id, l2tp_session_id);
	}
	else
	{
		snprintf(hdr->name, sizeof(hdr->name), "vlan_%d_l2tp_%d_v6", vlan_id, l2tp_session_id);
	}
	hdr->hdr_len = 96;
	hdr->type = IPA_HDR_L2_ETHERNET_II;
	hdr->is_partial = 0;

	/* Update the VLAN header. */
	for(i = 0; i < tx_prop->num_tx_props; i++)
	{
		if(tx_prop->tx[i].ip == IPA_IP_v6)
		{
			memset(&copy_hdr, 0, sizeof(copy_hdr));
			strlcpy(copy_hdr.name, tx_prop->tx[i].hdr_name,
				sizeof(copy_hdr.name));
			IPACM_LOG(IPACM_LOG_DEBUG, "Header name: %s in tx:%d\n", copy_hdr.name, i);
			if(m_header.CopyHeader(&copy_hdr) == false)
			{
				IPACM_LOG(IPACM_LOG_ERR, "Failed to get partial header.\n");
				free(hdr_table);
				return IPACM_FAILURE;
			}
			IPACM_LOG(IPACM_LOG_DEBUG, "Header length: %d\n", copy_hdr.hdr_len);
			memcpy(hdr->hdr, copy_hdr.hdr, hdr->hdr_len);
			break;
		}
	}
	/* copy vlan client mac */
	memcpy(hdr->hdr, vlan_client_mac, 6);
	/* VLAN ID is 12 bits. So update accordingly. */
	hdr->hdr[15] = (uint8_t)vlan_id & 0xFF;
	hdr->hdr[14] = (uint8_t)(vlan_id >> 8) & 0x0F;

	/* Update IPv6 Version. */
	hdr->hdr[18] = 0x60;	/* version */
	hdr->hdr[24] = 0x11; /* next header = UDP */
	hdr->hdr[25] = 0x40; /* hop limit = 64 */
	for(i = 0; i < 4; i++)
	{
		vlan_iface_ipv6_addr_network[i] = htonl(vlan_iface_ipv6_addr[i]);
		vlan_client_ipv6_addr_network[i] = htonl(vlan_client_ipv6_addr[i]);
	}
	memcpy(hdr->hdr + 26, vlan_iface_ipv6_addr_network, 16); /* source IPv6 addr */
	memcpy(hdr->hdr + 42, vlan_client_ipv6_addr_network, 16); /* dest IPv6 addr */
	/* Update UDP source port and Destination Port*/
	*(uint16_t *)(&hdr->hdr[58]) = htons(src_port);
	*(uint16_t *)(&hdr->hdr[60]) = htons(dst_port);
	/* Update the UDP Version info. */
	*(uint32_t *)(&hdr->hdr[66]) = 0x0300;
	/* Updated the Session ID. */
	hdr->hdr[73] = (uint8_t)(l2tp_session_id & 0xFF); /* l2tp header */
	hdr->hdr[72] = (uint8_t)(l2tp_session_id >> 8 & 0xFF);
	hdr->hdr[71] = (uint8_t)(l2tp_session_id >> 16 & 0xFF);
	hdr->hdr[70] = (uint8_t)(l2tp_session_id >> 24 & 0xFF);

	if(iptype == IPA_IP_v4)
	{
		/* Update Inner Ether Type to 0x800.*/
		hdr->hdr[94] = 0x08;
		hdr->hdr[95] = 0x00;
	}
	else
	{
		/* Update Inner Ether Type to 0x86dd.*/
		hdr->hdr[94] = 0x86;
		hdr->hdr[95] = 0xdd;
	}

	if(m_header.AddHeader(hdr_table) == false)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to add hdr with status: %d\n", hdr_table->hdr[0].status);
		free(hdr_table);
		return IPACM_FAILURE;
	}
	*hdr_hdl = hdr_table->hdr[0].hdr_hdl;
	IPACM_LOG(IPACM_LOG_DEBUG, "Installed L2TP over UDP hdr: hdl %d\n", *hdr_hdl);
	free(hdr_table);

	/* =========== install hdr proc ctx (populate src/dst MAC and Ether type) ============= */
	size = sizeof(ipa_ioc_add_hdr_proc_ctx) + sizeof(ipa_hdr_proc_ctx_add);
	hdr_proc_ctx_table = (ipa_ioc_add_hdr_proc_ctx*)malloc(size);
	if(hdr_proc_ctx_table == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate memory.\n");
		return IPACM_FAILURE;
	}
	memset(hdr_proc_ctx_table, 0, size);

	hdr_proc_ctx_table->commit = 1;
	hdr_proc_ctx_table->num_proc_ctxs = 1;
	hdr_proc_ctx = &hdr_proc_ctx_table->proc_ctx[0];

	hdr_proc_ctx->type = IPA_HDR_PROC_L2TP_UDP_HEADER_ADD;
	hdr_proc_ctx->hdr_hdl = *hdr_hdl;
	hdr_proc_ctx->l2tp_params.hdr_add_param.eth_hdr_retained = 1;
	/* Boolean to indicate whether uC needs to perform second pass or not. */
	hdr_proc_ctx->l2tp_params.hdr_add_param.second_pass = 0;
	hdr_proc_ctx->l2tp_params.hdr_add_param.input_ip_version = iptype;
	hdr_proc_ctx->l2tp_params.hdr_add_param.output_ip_version = IPA_IP_v6;
	if(m_header.AddHeaderProcCtx(hdr_proc_ctx_table) == false)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to add hdr proc ctx with status: %d\n", hdr_proc_ctx_table->proc_ctx[0].status);
		free(hdr_proc_ctx_table);
		return IPACM_FAILURE;
	}
	*hdr_proc_ctx_hdl = hdr_proc_ctx_table->proc_ctx[0].proc_ctx_hdl;
	IPACM_LOG(IPACM_LOG_DEBUG, "Installed hdr proc ctx: hdl %d\n", *hdr_proc_ctx_hdl);
	free(hdr_proc_ctx_table);

	/* =========== install routing rules (match dst MAC then doing UCP) ============= */
	*num_rt_hdl = each_client_rt_rule_count[iptype];
	size = sizeof(ipa_ioc_add_rt_rule) + (*num_rt_hdl) * sizeof(ipa_rt_rule_add);
	rt_rule_table = (ipa_ioc_add_rt_rule*)malloc(size);
	if (rt_rule_table == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate memory.\n");
		return IPACM_FAILURE;
	}
	memset(rt_rule_table, 0, size);

	rt_rule_table->commit = 1;
	rt_rule_table->ip = iptype;
	rt_rule_table->num_rules = *num_rt_hdl;
	snprintf(rt_rule_table->rt_tbl_name, sizeof(rt_rule_table->rt_tbl_name), "l2tp");
	rt_rule_table->rt_tbl_name[IPA_RESOURCE_NAME_MAX-1] = 0;

	position = 0;
	for(i = 0; i < iface_query->num_tx_props; i++)
	{
		if(tx_prop->tx[i].ip == iptype)
		{
			if(position >= *num_rt_hdl || position >= MAX_NUM_PROP)
			{
				IPACM_LOG(IPACM_LOG_ERR, "Number of routing rules already exceeds limit.\n");
				free(rt_rule_table);
				return IPACM_FAILURE;
			}

			rt_rule = &rt_rule_table->rules[position];
			rt_rule->at_rear = false;
			rt_rule->status = -1;
			rt_rule->rt_rule_hdl = -1;
			rt_rule->rule.hashable = false;	//WLAN->ETH direction rules are set to non-hashable to keep consistent with the other direction
			rt_rule->rule.hdr_hdl = 0;
			rt_rule->rule.hdr_proc_ctx_hdl = *hdr_proc_ctx_hdl;
			rt_rule->rule.dst = tx_prop->tx[i].dst_pipe;

			memcpy(&rt_rule->rule.attrib, &tx_prop->tx[i].attrib, sizeof(rt_rule->rule.attrib));
			/* This is to maintain backward compatibility. Currently WLAN header is only Ethernet header. */
			if(peer_l2_hdr_type == IPA_HDR_L2_ETHERNET_II)
				rt_rule->rule.attrib.attrib_mask |= IPA_FLT_MAC_DST_ADDR_ETHER_II;
			else
				rt_rule->rule.attrib.attrib_mask |= IPA_FLT_MAC_DST_ADDR_802_3;
			memcpy(rt_rule->rule.attrib.dst_mac_addr, dst_mac, sizeof(rt_rule->rule.attrib.dst_mac_addr));
			memset(rt_rule->rule.attrib.dst_mac_addr_mask, 0xFF, sizeof(rt_rule->rule.attrib.dst_mac_addr_mask));
			position++;
		}
	}
	if(m_routing.AddRoutingRule(rt_rule_table) == false)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to add first pass rt rules.\n");
		free(rt_rule_table);
		return IPACM_FAILURE;
	}
	for(i = 0; i < position; i++)
	{
		rt_rule_hdl[i] = rt_rule_table->rules[i].rt_rule_hdl;
	}
	free(rt_rule_table);

	return IPACM_SUCCESS;
}

/* delete l2tp udp rt rule for l2tp client */
int IPACM_Lan::del_l2tp_udp_rt_rule(ipa_ip_type iptype, uint32_t hdr_hdl, uint32_t hdr_proc_ctx_hdl,
	int num_rt_hdl, uint32_t *rt_rule_hdl)
{
	int i;

	if(num_rt_hdl < 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Invalid num rt rule: %d\n", num_rt_hdl);
		return IPACM_FAILURE;
	}

	for(i = 0; i < num_rt_hdl; i++)
	{
		if(rt_rule_hdl != NULL)
		{
			if(m_routing.DeleteRoutingHdl(rt_rule_hdl[i], iptype) == false)
			{
				return IPACM_FAILURE;
			}
		}
	}

	if(hdr_proc_ctx_hdl != 0)
	{
		if(m_header.DeleteHeaderProcCtx(hdr_proc_ctx_hdl) == false)
		{
			return IPACM_FAILURE;
		}
	}

	if(hdr_hdl != 0)
	{
		if(m_header.DeleteHeaderHdl(hdr_hdl) == false)
		{
			return IPACM_FAILURE;
		}
	}

	return IPACM_SUCCESS;
}

/* add l2tp udp rt rule for non l2tp client */
int IPACM_Lan::add_l2tp_udp_rt_rule(ipa_ip_type iptype, uint8_t *dst_mac, uint32_t *hdr_proc_ctx_hdl,
	int *num_rt_hdl, uint32_t *rt_rule_hdl)
{
	int i, size, position;
	ipa_ioc_add_hdr_proc_ctx *hdr_proc_ctx_table;
	ipa_hdr_proc_ctx_add *hdr_proc_ctx;
	ipa_ioc_add_rt_rule* rt_rule_table;
	ipa_rt_rule_add *rt_rule;
	ipa_ioc_get_hdr hdr;

	if(tx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "No tx prop.\n");
		return IPACM_FAILURE;
	}

	memset(&hdr, 0, sizeof(hdr));
	for(i = 0; i < tx_prop->num_tx_props; i++)
	{
		if(tx_prop->tx[i].ip == iptype)
		{
			strlcpy(hdr.name, tx_prop->tx[i].hdr_name,
				sizeof(hdr.name));
			break;
		}
	}
	if(m_header.GetHeaderHandle(&hdr) == false)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to get template hdr hdl.\n");
		return IPACM_FAILURE;
	}

	/* =========== install hdr proc ctx (uC needs to remove IPv6(40) + UDP (8) +L2TP (16) header + Inner ETH (14) = 78 bytes) ============= */
	if(*hdr_proc_ctx_hdl != 0)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "Hdr proc ctx was added before.\n");
	}
	else
	{
		size = sizeof(ipa_ioc_add_hdr_proc_ctx) + sizeof(ipa_hdr_proc_ctx_add);
		hdr_proc_ctx_table = (ipa_ioc_add_hdr_proc_ctx*)malloc(size);
		if(hdr_proc_ctx_table == NULL)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate memory.\n");
			return IPACM_FAILURE;
		}
		memset(hdr_proc_ctx_table, 0, size);

		hdr_proc_ctx_table->commit = 1;
		hdr_proc_ctx_table->num_proc_ctxs = 1;
		hdr_proc_ctx = &hdr_proc_ctx_table->proc_ctx[0];

		hdr_proc_ctx->type = IPA_HDR_PROC_L2TP_UDP_HEADER_REMOVE;
		hdr_proc_ctx->hdr_hdl = hdr.hdl;
		hdr_proc_ctx->l2tp_params.hdr_remove_param.hdr_len_remove = 78;
		hdr_proc_ctx->l2tp_params.hdr_remove_param.eth_hdr_retained = 1;
		hdr_proc_ctx->l2tp_params.is_dst_pipe_valid = 1;
		hdr_proc_ctx->l2tp_params.dst_pipe = tx_prop->tx[0].dst_pipe;
		IPACM_LOG(IPACM_LOG_DEBUG, "Header_remove: hdr len %d, hdr retained %d, dst client: %d\n",
			hdr_proc_ctx->l2tp_params.hdr_remove_param.hdr_len_remove,
			hdr_proc_ctx->l2tp_params.hdr_remove_param.eth_hdr_retained,
			hdr_proc_ctx->l2tp_params.dst_pipe);
		if(m_header.AddHeaderProcCtx(hdr_proc_ctx_table) == false)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Failed to add hdr proc ctx with status: %d\n", hdr_proc_ctx_table->proc_ctx[0].status);
			free(hdr_proc_ctx_table);
			return IPACM_FAILURE;
		}
		*hdr_proc_ctx_hdl = hdr_proc_ctx_table->proc_ctx[0].proc_ctx_hdl;
		IPACM_LOG(IPACM_LOG_INFO, "Installed hdr proc ctx: hdl %d\n", *hdr_proc_ctx_hdl);
		free(hdr_proc_ctx_table);
	}

	/* =========== install rt rules (match dst MAC within 64 bytes header) ============= */
	*num_rt_hdl = each_client_rt_rule_count[iptype];
	size = sizeof(ipa_ioc_add_rt_rule) + (*num_rt_hdl) * sizeof(ipa_rt_rule_add);
	rt_rule_table = (ipa_ioc_add_rt_rule*)malloc(size);
	if (rt_rule_table == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate memory.\n");
		return IPACM_FAILURE;
	}
	memset(rt_rule_table, 0, size);

	rt_rule_table->commit = 1;
	rt_rule_table->ip = iptype;
	rt_rule_table->num_rules = *num_rt_hdl;
	snprintf(rt_rule_table->rt_tbl_name, sizeof(rt_rule_table->rt_tbl_name), "l2tp");
	rt_rule_table->rt_tbl_name[IPA_RESOURCE_NAME_MAX-1] = 0;

	position = 0;
	for(i = 0; i < iface_query->num_tx_props; i++)
	{
		if(tx_prop->tx[i].ip == iptype)
		{
			if(position >= *num_rt_hdl || position >= MAX_NUM_PROP)
			{
				IPACM_LOG(IPACM_LOG_INFO, "Number of routing rules already exceeds limit.\n");
				free(rt_rule_table);
				return IPACM_FAILURE;
			}

			rt_rule = &rt_rule_table->rules[position];
			rt_rule->at_rear = false;
			rt_rule->status = -1;
			rt_rule->rt_rule_hdl = -1;
			rt_rule->rule.hashable = false;	//ETH->WLAN direction rules need to be non-hashable due to encapsulation

			rt_rule->rule.hdr_hdl = 0;
			rt_rule->rule.hdr_proc_ctx_hdl = *hdr_proc_ctx_hdl;
			rt_rule->rule.dst = tx_prop->tx[i].dst_pipe;

			memcpy(&rt_rule->rule.attrib, &tx_prop->tx[i].attrib, sizeof(rt_rule->rule.attrib));

			rt_rule->rule.attrib.attrib_mask |= IPA_FLT_L2TP_UDP_INNER_MAC_DST_ADDR;
			memset(rt_rule->rule.attrib.dst_mac_addr_mask, 0xFF, sizeof(rt_rule->rule.attrib.dst_mac_addr_mask));
			memcpy(rt_rule->rule.attrib.dst_mac_addr, dst_mac, sizeof(rt_rule->rule.attrib.dst_mac_addr));

			position++;
		}
	}
	if(m_routing.AddRoutingRule(rt_rule_table) == false)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to add first pass rt rules.\n");
		free(rt_rule_table);
		return IPACM_FAILURE;
	}
	for(i = 0; i < position; i++)
		rt_rule_hdl[i] = rt_rule_table->rules[i].rt_rule_hdl;

	free(rt_rule_table);
	return IPACM_SUCCESS;
}

/* add l2tp udp flt rule on l2tp interface */
int IPACM_Lan::add_l2tp_udp_flt_rule(uint8_t *dst_mac, uint32_t *vlan_iface_ipv6_addr,
	uint32_t *vlan_client_ipv6_addr, uint16_t src_port, uint16_t dst_port, uint32_t *flt_rule_hdl)
{
	int len;
	int fd_ipa = 0;
	struct ipa_flt_rule_add flt_rule_entry;
	struct ipa_ioc_add_flt_rule_after *pFilteringTable = NULL;
	ipa_ioc_get_rt_tbl rt_tbl;
	int ret = IPACM_SUCCESS;

	if (rx_prop == NULL || tx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "No rx or tx properties registered for iface %s\n", dev_name);
		return IPACM_FAILURE;
	}

	len = sizeof(struct ipa_ioc_add_flt_rule_after) + sizeof(struct ipa_flt_rule_add);
	pFilteringTable = (struct ipa_ioc_add_flt_rule_after*)malloc(len);
	if (!pFilteringTable)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate ipa_ioc_add_flt_rule_after memory...\n");
		return IPACM_FAILURE;
	}
	memset(pFilteringTable, 0, len);

	pFilteringTable->commit = 1;
	pFilteringTable->ep = rx_prop->rx[0].src_pipe;
	pFilteringTable->ip = IPA_IP_v6;
	pFilteringTable->num_rules = 1;
	pFilteringTable->add_after_hdl = l2tp_udp_dflt_flt_tule_offset;

	fd_ipa = open(IPA_DEVICE_NAME, O_RDWR);
	if(fd_ipa == 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to open %s\n",IPA_DEVICE_NAME);
		ret = IPACM_FAILURE;
		goto end;
	}

	rt_tbl.ip = IPA_IP_v6;
	snprintf(rt_tbl.name, sizeof(rt_tbl.name), "l2tp");
	rt_tbl.name[IPA_RESOURCE_NAME_MAX-1] = '\0';
	IPACM_LOG(IPACM_LOG_DEBUG, "This flt rule points to rt tbl %s.\n", rt_tbl.name);
	if(m_routing.GetRoutingTable(&rt_tbl) == false)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to get routing table from name\n");
		ret = IPACM_FAILURE;
		goto end;
	}

	memset(&flt_rule_entry, 0, sizeof(flt_rule_entry));
	flt_rule_entry.at_rear = 1;

	flt_rule_entry.rule.retain_hdr = 0;
	flt_rule_entry.rule.to_uc = 0;
	flt_rule_entry.rule.action = IPA_PASS_TO_ROUTING;
	flt_rule_entry.rule.eq_attrib_type = 0;
	flt_rule_entry.rule.rt_tbl_hdl = rt_tbl.hdl;
	flt_rule_entry.rule.hashable = false;	//ETH->WLAN direction rules need to be non-hashable due to encapsulation

	memcpy(&flt_rule_entry.rule.attrib, &rx_prop->rx[0].attrib, sizeof(flt_rule_entry.rule.attrib));

	/* Match if it is an L2TP packet and then match the desination mac. */
	flt_rule_entry.rule.attrib.attrib_mask |= IPA_FLT_DST_ADDR;
	memcpy(flt_rule_entry.rule.attrib.u.v6.dst_addr, vlan_iface_ipv6_addr,
		sizeof(flt_rule_entry.rule.attrib.u.v6.dst_addr));
	memset(flt_rule_entry.rule.attrib.u.v6.dst_addr_mask, 0xFF,
		sizeof(flt_rule_entry.rule.attrib.u.v6.dst_addr_mask));

	flt_rule_entry.rule.attrib.attrib_mask |= IPA_FLT_SRC_ADDR;
	memcpy(flt_rule_entry.rule.attrib.u.v6.src_addr, vlan_client_ipv6_addr,
		sizeof(flt_rule_entry.rule.attrib.u.v6.src_addr));
	memset(flt_rule_entry.rule.attrib.u.v6.src_addr_mask, 0xFF,
		sizeof(flt_rule_entry.rule.attrib.u.v6.src_addr_mask));

	flt_rule_entry.rule.attrib.attrib_mask |= IPA_FLT_DST_PORT;
	flt_rule_entry.rule.attrib.dst_port = dst_port;

	flt_rule_entry.rule.attrib.attrib_mask |= IPA_FLT_SRC_PORT;
	flt_rule_entry.rule.attrib.src_port = src_port;

	flt_rule_entry.rule.attrib.attrib_mask |= IPA_FLT_NEXT_HDR;
	flt_rule_entry.rule.attrib.u.v6.next_hdr = (uint8_t)IPACM_FIREWALL_IPPROTO_UDP;

	/* flt rule is matching dst MAC within 62 bytes header */
	flt_rule_entry.rule.attrib.attrib_mask |= IPA_FLT_L2TP_UDP_INNER_MAC_DST_ADDR;
	memset(flt_rule_entry.rule.attrib.dst_mac_addr_mask, 0xFF, sizeof(flt_rule_entry.rule.attrib.dst_mac_addr_mask));
	memcpy(flt_rule_entry.rule.attrib.dst_mac_addr, dst_mac, sizeof(flt_rule_entry.rule.attrib.dst_mac_addr));

	memcpy(&(pFilteringTable->rules[0]), &flt_rule_entry, sizeof(flt_rule_entry));
	if(m_filtering.AddFilteringRuleAfter(pFilteringTable) == false)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to add client filtering rules.\n");
		ret = IPACM_FAILURE;
		goto end;
	}
	*flt_rule_hdl = pFilteringTable->rules[0].flt_rule_hdl;

end:
	if (pFilteringTable)
		free(pFilteringTable);
	if (fd_ipa)
		close(fd_ipa);
	return ret;
}

/* add default exception rules for l2tp udp client */
int IPACM_Lan::add_l2tp_udp_dflt_flt_rules(uint32_t *l2tp_dflt_rules)
{
	int len, i =0;
	int fd_ipa;
	struct ipa_flt_rule_add flt_rule_entry;
	struct ipa_ioc_add_flt_rule_after *pFilteringTable = NULL;
	int ret = IPACM_SUCCESS;

	if (rx_prop == NULL || tx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "No rx or tx properties registered for iface %s\n", dev_name);
		return IPACM_FAILURE;
	}

	len = sizeof(struct ipa_ioc_add_flt_rule_after) + NUM_L2TP_UDP_DFLT_RULES*sizeof(struct ipa_flt_rule_add);
	pFilteringTable = (struct ipa_ioc_add_flt_rule_after*)malloc(len);
	if (!pFilteringTable)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate ipa_ioc_add_flt_rule_after memory...\n");
		return IPACM_FAILURE;
	}
	memset(pFilteringTable, 0, len);

	pFilteringTable->commit = 1;
	pFilteringTable->ep = rx_prop->rx[0].src_pipe;
	pFilteringTable->ip = IPA_IP_v6;
	pFilteringTable->num_rules = NUM_L2TP_UDP_DFLT_RULES;
	pFilteringTable->add_after_hdl = eth_bridge_flt_rule_offset[0][IPA_IP_v6];

	fd_ipa = open(IPA_DEVICE_NAME, O_RDWR);
	if(fd_ipa == 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to open %s\n",IPA_DEVICE_NAME);
		ret = IPACM_FAILURE;
		goto end;
	}

	memset(&flt_rule_entry, 0, sizeof(flt_rule_entry));
	flt_rule_entry.at_rear = 0;

	flt_rule_entry.rule.retain_hdr = 0;
	flt_rule_entry.rule.to_uc = 0;
	flt_rule_entry.rule.action = IPA_PASS_TO_EXCEPTION;
	flt_rule_entry.rule.eq_attrib_type = 0;
	flt_rule_entry.rule.hashable = false;	//ETH->WLAN direction rules need to be non-hashable due to encapsulation

	memcpy(&flt_rule_entry.rule.attrib, &rx_prop->rx[0].attrib, sizeof(flt_rule_entry.rule.attrib));

	/* Add Frag exception rule for external packet. In L2TP scenario, there can be frag packets
	 * with only frag exception header and do not containing the offset or MF bit. These packets
	 * will not match IS_FRAG equation. We need to explicitly match the next header byte.
	 */
	flt_rule_entry.rule.attrib.ext_attrib_mask |= IPA_FLT_EXT_NEXT_HDR;
	flt_rule_entry.rule.attrib.u.v6.next_hdr = (uint8_t)IPACM_FIREWALL_IPPROTO_FRAG_HDR;
	memcpy(&(pFilteringTable->rules[0]), &flt_rule_entry, sizeof(flt_rule_entry));

	/* ARP Exception rule. */
	flt_rule_entry.rule.attrib.ext_attrib_mask &= ~IPA_FLT_EXT_NEXT_HDR;
	flt_rule_entry.rule.attrib.ext_attrib_mask |= IPA_FLT_EXT_L2TP_UDP_INNER_ETHER_TYPE;
	flt_rule_entry.rule.attrib.ether_type = ETH_P_ARP;
	flt_rule_entry.rule.attrib.attrib_mask |= IPA_FLT_NEXT_HDR;
	flt_rule_entry.rule.attrib.u.v6.next_hdr = (uint8_t)IPACM_FIREWALL_IPPROTO_UDP;
	memcpy(&(pFilteringTable->rules[1]), &flt_rule_entry, sizeof(flt_rule_entry));

	/* TCP SYN Exception rule for inner IPv4 packet. */
	flt_rule_entry.rule.attrib.ext_attrib_mask |= IPA_FLT_EXT_L2TP_UDP_TCP_SYN;
	flt_rule_entry.rule.attrib.ether_type = ETH_P_IP;
	memcpy(&(pFilteringTable->rules[2]), &flt_rule_entry, sizeof(flt_rule_entry));

	/* TCP SYN Exception rule for inner IPv6 packet. */
	flt_rule_entry.rule.attrib.ext_attrib_mask |= IPA_FLT_EXT_L2TP_UDP_TCP_SYN;
	flt_rule_entry.rule.attrib.ether_type = ETH_P_IPV6;
	memcpy(&(pFilteringTable->rules[3]), &flt_rule_entry, sizeof(flt_rule_entry));

	/* ICMPv6 Exception rule for inner IPv6 packet. */
	flt_rule_entry.rule.attrib.ext_attrib_mask &= ~IPA_FLT_EXT_L2TP_UDP_TCP_SYN;
	flt_rule_entry.rule.attrib.ext_attrib_mask |= IPA_FLT_EXT_L2TP_UDP_INNER_NEXT_HDR;
	flt_rule_entry.rule.attrib.l2tp_udp_next_hdr = (uint8_t)IPACM_FIREWALL_IPPROTO_ICMP6;
	memcpy(&(pFilteringTable->rules[4]), &flt_rule_entry, sizeof(flt_rule_entry));

	if(m_filtering.AddFilteringRuleAfter(pFilteringTable) == false)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to add client filtering rules.\n");
		ret = IPACM_FAILURE;
		goto end;
	}
	for (i = 0; i < NUM_L2TP_UDP_DFLT_RULES; i++)
		l2tp_dflt_rules[i] = pFilteringTable->rules[i].flt_rule_hdl;

	/* Update the dflt flt rule offset so that client rules are added after this rule. */
	l2tp_udp_dflt_flt_tule_offset = l2tp_dflt_rules[NUM_L2TP_UDP_DFLT_RULES-1];

end:
	if (pFilteringTable)
		free(pFilteringTable);
	if (fd_ipa)
		close(fd_ipa);

	return ret;
}

/* delete l2tp flt rule on l2tp interface */
int IPACM_Lan::del_l2tp_udp_dflt_flt_rules(uint32_t *dflt_rules)
{

	if(m_filtering.DeleteFilteringHdls(dflt_rules, IPA_IP_v6, NUM_L2TP_UDP_DFLT_RULES) == false)
	{
		return IPACM_FAILURE;
	}
	l2tp_udp_dflt_flt_tule_offset = eth_bridge_flt_rule_offset[0][IPA_IP_v6];
	return IPACM_SUCCESS;
}


/* add l2tp udp flt rule on non l2tp interface */
int IPACM_Lan::add_l2tp_udp_flt_rule(ipa_ip_type iptype, uint8_t *dst_mac,
	uint16_t mtu, uint32_t *flt_rule_hdl)
{
	int len;
	struct ipa_flt_rule_add flt_rule_entry;
	struct ipa_ioc_add_flt_rule_after *pFilteringTable = NULL;
	struct ipa_ioc_get_rt_tbl_indx rt_tbl_idx;
	int fd_ipa = 0;
	ipa_ioc_get_rt_tbl rt_tbl;
	int ret = IPACM_SUCCESS;

	if (rx_prop == NULL || tx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "No rx or tx properties registered for iface %s\n", dev_name);
		return IPACM_FAILURE;
	}

	fd_ipa = open(IPA_DEVICE_NAME, O_RDWR);
	if(0 == fd_ipa)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to open %s\n",IPA_DEVICE_NAME);
		return IPACM_FAILURE;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "Dst client MAC 0x%02x%02x%02x%02x%02x%02x.\n", dst_mac[0], dst_mac[1],
		dst_mac[2], dst_mac[3], dst_mac[4], dst_mac[5]);

	len = sizeof(struct ipa_ioc_add_flt_rule_after) + sizeof(struct ipa_flt_rule_add);
	pFilteringTable = (struct ipa_ioc_add_flt_rule_after*)malloc(len);
	if (!pFilteringTable)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate ipa_ioc_add_flt_rule_after memory...\n");
		ret = IPACM_FAILURE;
		goto end;
	}
	memset(pFilteringTable, 0, len);

	pFilteringTable->commit = 1;
	pFilteringTable->ep = rx_prop->rx[0].src_pipe;
	pFilteringTable->ip = iptype;
	pFilteringTable->num_rules = 1;
	pFilteringTable->add_after_hdl = eth_bridge_flt_rule_offset[0][iptype];

	/* =========== add flt rule (match dst MAC) ============= */
	rt_tbl.ip = iptype;
	snprintf(rt_tbl.name, sizeof(rt_tbl.name), "l2tp");
	IPACM_LOG(IPACM_LOG_DEBUG, "This flt rule points to rt tbl %s.\n", rt_tbl.name);

	if(m_routing.GetRoutingTable(&rt_tbl) == false)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to get routing table.\n");
		ret = IPACM_FAILURE;
		goto end;
	}

	memset(&flt_rule_entry, 0, sizeof(flt_rule_entry));
	flt_rule_entry.at_rear = 1;

	flt_rule_entry.rule.retain_hdr = 0;
	flt_rule_entry.rule.to_uc = 0;
	flt_rule_entry.rule.action = IPA_PASS_TO_ROUTING;
	flt_rule_entry.rule.eq_attrib_type = 0;
	flt_rule_entry.rule.rt_tbl_hdl = rt_tbl.hdl;
	flt_rule_entry.rule.hashable = false;	//WLAN->ETH direction rules are set to non-hashable to keep consistent with the other direction

	memcpy(&flt_rule_entry.rule.attrib, &rx_prop->rx[0].attrib, sizeof(flt_rule_entry.rule.attrib));
	if(tx_prop->tx[0].hdr_l2_type == IPA_HDR_L2_ETHERNET_II)
	{
		flt_rule_entry.rule.attrib.attrib_mask |= IPA_FLT_MAC_DST_ADDR_ETHER_II;
	}
	else
	{
		flt_rule_entry.rule.attrib.attrib_mask |= IPA_FLT_MAC_DST_ADDR_802_3;
	}

	memcpy(flt_rule_entry.rule.attrib.dst_mac_addr, dst_mac, sizeof(flt_rule_entry.rule.attrib.dst_mac_addr));
	memset(flt_rule_entry.rule.attrib.dst_mac_addr_mask, 0xFF, sizeof(flt_rule_entry.rule.attrib.dst_mac_addr_mask));
	/* Make sure packets are within MTU range. */
	flt_rule_entry.rule.attrib.ext_attrib_mask |= IPA_FLT_EXT_MTU;
	/* Update the payload length based on IP type. For IPv4, length field includes the header.
	 * For IPv6, length field doesn't include header so we need to subtract IPv6 header length
	 * of 40 bytes.
	 */
	flt_rule_entry.rule.attrib.payload_length = (iptype == IPA_IP_v4) ? mtu : (mtu - 40);
	memcpy(&(pFilteringTable->rules[0]), &flt_rule_entry, sizeof(flt_rule_entry));
	if (false == m_filtering.AddFilteringRuleAfter(pFilteringTable))
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to add first pass filtering rules.\n");
		ret = IPACM_FAILURE;
		goto end;
	}
	*flt_rule_hdl = pFilteringTable->rules[0].flt_rule_hdl;

end:
	if (pFilteringTable)
		free(pFilteringTable);
	if (fd_ipa)
		close(fd_ipa);

	return ret;
}

/* delete l2tp udp flt rule on non l2tp interface */
int IPACM_Lan::del_l2tp_udp_flt_rule(ipa_ip_type iptype, uint32_t flt_rule_hdl)
{
	if(flt_rule_hdl != 0)
	{
		if(m_filtering.DeleteFilteringHdls(&flt_rule_hdl, iptype, 1) == false)
		{
			return IPACM_FAILURE;
		}
	}
	return IPACM_SUCCESS;
}

#endif

#endif

/* add tcp syn flt rule */
int IPACM_Lan::add_tcp_syn_flt_rule(ipa_ip_type iptype)
{
	int len;
	struct ipa_flt_rule_add flt_rule_entry;
	ipa_ioc_add_flt_rule *m_pFilteringTable;
	int j, idx = 0;

	if(rx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "No rx properties registered for iface %s\n", dev_name);
		return IPACM_SUCCESS;
	}

	len = sizeof(struct ipa_ioc_add_flt_rule) + sizeof(struct ipa_flt_rule_add);
	m_pFilteringTable = (struct ipa_ioc_add_flt_rule *)malloc(len);
	if(!m_pFilteringTable)
	{
		perror("Not enough memory.\n");
		IPACM_LOG(IPACM_LOG_ERR, "Not enough memory.\n");
		return IPACM_FAILURE;
	}

	for (j = 0; j < rx_prop->num_rx_props / 2 && j < IPA_MAX_NUM_PROPS; j++)
	{
		idx = j * 2;
		IPACM_LOG(IPACM_LOG_DEBUG, "Install rules at idx %d\n", idx);

		memset(m_pFilteringTable, 0, len);

		m_pFilteringTable->commit = 1;
		m_pFilteringTable->ep = rx_prop->rx[idx].src_pipe;
		m_pFilteringTable->global = false;
		m_pFilteringTable->ip = iptype;
		m_pFilteringTable->num_rules = 1;

		memset(&flt_rule_entry, 0, sizeof(flt_rule_entry));
		flt_rule_entry.at_rear = true;
		flt_rule_entry.rule.retain_hdr = 1;
		flt_rule_entry.flt_rule_hdl = -1;
		flt_rule_entry.status = -1;
		flt_rule_entry.rule.action = IPA_PASS_TO_EXCEPTION;

		memcpy(&flt_rule_entry.rule.attrib, &rx_prop->rx[idx].attrib,
			   sizeof(flt_rule_entry.rule.attrib));
		flt_rule_entry.rule.attrib.attrib_mask |= IPA_FLT_TCP_SYN;
		if (iptype == IPA_IP_v4)
		{
			flt_rule_entry.rule.attrib.attrib_mask |= IPA_FLT_PROTOCOL;
			flt_rule_entry.rule.attrib.u.v4.protocol = 6;
		} else
		{
			flt_rule_entry.rule.attrib.attrib_mask |= IPA_FLT_NEXT_HDR;
			flt_rule_entry.rule.attrib.u.v6.next_hdr = 6;
		}

		memcpy(&(m_pFilteringTable->rules[0]), &flt_rule_entry, sizeof(flt_rule_entry));

		if (false == m_filtering.AddFilteringRule(m_pFilteringTable))
		{
			IPACM_LOG(IPACM_LOG_ERR, "Error Adding RuleTable(0) to Filtering, aborting...\n");
			free(m_pFilteringTable);
			return IPACM_FAILURE;
		}

		tcp_syn_flt_rule_hdl[j][iptype] = m_pFilteringTable->rules[0].flt_rule_hdl;
		IPACM_Iface::ipacmcfg->increaseFltRuleCount(rx_prop->rx[idx].src_pipe, iptype, 1);
	}

	free(m_pFilteringTable);
	return IPACM_SUCCESS;
}

/* add tcp syn flt rule for l2tp interface*/
int IPACM_Lan::add_tcp_syn_flt_rule_l2tp(ipa_ip_type inner_ip_type)
{
	int len;
	struct ipa_flt_rule_add flt_rule_entry;
	ipa_ioc_add_flt_rule *m_pFilteringTable;

	if(rx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "No rx properties registered for iface %s\n", dev_name);
		return IPACM_SUCCESS;
	}

	len = sizeof(struct ipa_ioc_add_flt_rule) + sizeof(struct ipa_flt_rule_add);
	m_pFilteringTable = (struct ipa_ioc_add_flt_rule *)malloc(len);
	if(!m_pFilteringTable)
	{
		perror("Not enough memory.\n");
		IPACM_LOG(IPACM_LOG_ERR, "Not enough memory.\n");
		return IPACM_FAILURE;
	}
	memset(m_pFilteringTable, 0, len);

	m_pFilteringTable->commit = 1;
	m_pFilteringTable->ep = rx_prop->rx[0].src_pipe;
	m_pFilteringTable->global = false;
	m_pFilteringTable->ip = IPA_IP_v6;
	m_pFilteringTable->num_rules = 1;

	memset(&flt_rule_entry, 0, sizeof(flt_rule_entry));
	flt_rule_entry.at_rear = true;
	flt_rule_entry.rule.retain_hdr = 1;
	flt_rule_entry.flt_rule_hdl = -1;
	flt_rule_entry.status = -1;
	flt_rule_entry.rule.action = IPA_PASS_TO_EXCEPTION;

	memcpy(&flt_rule_entry.rule.attrib, &rx_prop->rx[0].attrib,
		sizeof(flt_rule_entry.rule.attrib));
	flt_rule_entry.rule.attrib.attrib_mask |= IPA_FLT_TCP_SYN_L2TP;
	if(inner_ip_type == IPA_IP_v4)
	{
		flt_rule_entry.rule.attrib.ether_type = 0x0800;
	}
	else
	{
		flt_rule_entry.rule.attrib.ether_type = 0x86dd;
	}

	memcpy(&(m_pFilteringTable->rules[0]), &flt_rule_entry, sizeof(flt_rule_entry));

	if(false == m_filtering.AddFilteringRule(m_pFilteringTable))
	{
		IPACM_LOG(IPACM_LOG_ERR, "Error Adding RuleTable(0) to Filtering, aborting...\n");
		free(m_pFilteringTable);
		return IPACM_FAILURE;
	}

	tcp_syn_flt_rule_hdl[0][inner_ip_type] = m_pFilteringTable->rules[0].flt_rule_hdl;
	free(m_pFilteringTable);
	return IPACM_SUCCESS;
}

#ifdef FEATURE_L2TP
/* install l2tp dl rules */
int IPACM_Lan::install_l2tp_dl_rules(ipacm_event_data_all *data, int index)
{
	int i, size;
	ipa_ioc_add_hdr *hdr_table;
	ipa_hdr_add *hdr;
	ipa_ioc_add_hdr_proc_ctx *hdr_proc_ctx_table;
	ipa_hdr_proc_ctx_add *hdr_proc_ctx;
	ipa_ioc_add_rt_rule* rt_rule_table;
	ipa_rt_rule_add *rt_rule;
	ipa_ioc_copy_hdr copy_hdr;
	l2tp_vlan_mapping_info info;
	uint32_t vlan_iface_ipv6_addr_network[4], vlan_client_ipv6_addr_network[4];
	l2tp_client_info new_client_info;
	ipacm_cmd_q_data evt_data;
	ipacm_event_data_all *data_all;

	if(tx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "No tx prop.\n");
		return IPACM_FAILURE;
	}

	if(IPACM_Iface::ipacmcfg->get_vlan_l2tp_mapping(data->iface_name, info) == IPACM_FAILURE)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Fail to get vlan-l2tp mapping.\n");
		return IPACM_FAILURE;
	}

	get_client_memptr(eth_client, index)->v4_addr = data->ipv4_addr;
	is_l2tp_iface = true;
	memcpy(get_client_memptr(eth_client, index)->mac, data->mac_addr,
		IPA_MAC_ADDR_SIZE);

	/* =========== install first pass hdr template (IPv6 + L2TP + inner ETH header = 62 bytes) ============= */
	size = sizeof(ipa_ioc_add_hdr) + sizeof(ipa_hdr_add);
	hdr_table = (ipa_ioc_add_hdr*)malloc(size);
	if(hdr_table == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate memory.\n");
		return IPACM_FAILURE;
	}
	memset(hdr_table, 0, size);

	hdr_table->commit = 1;
	hdr_table->num_hdrs = 1;
	hdr = &hdr_table->hdr[0];

	snprintf(hdr->name, sizeof(hdr->name), "vlan_%d_l2tp_%d_v4", info.vlan_id, info.l2tp_session_id);

	hdr->hdr_len = 62;
	hdr->type = IPA_HDR_L2_ETHERNET_II;
	hdr->is_partial = 0;

	hdr->hdr[0] = 0x60;	/* version */
	hdr->hdr[6] = 0x73; /* next header = L2TP */
	hdr->hdr[7] = 0x40; /* hop limit = 64 */
	for(i = 0; i < 4; i++)
	{
		vlan_iface_ipv6_addr_network[i] = htonl(info.vlan_iface_ipv6_addr[i]);
		vlan_client_ipv6_addr_network[i] = htonl(info.vlan_client_ipv6_addr[i]);
	}
	memcpy(hdr->hdr + 8, vlan_iface_ipv6_addr_network, 16); /* source IPv6 addr */
	memcpy(hdr->hdr + 24, vlan_client_ipv6_addr_network, 16); /* dest IPv6 addr */
	hdr->hdr[43] = (uint8_t)(info.l2tp_session_id & 0xFF); /* l2tp header */
	hdr->hdr[42] = (uint8_t)(info.l2tp_session_id >> 8 & 0xFF);
	hdr->hdr[41] = (uint8_t)(info.l2tp_session_id >> 16 & 0xFF);
	hdr->hdr[40] = (uint8_t)(info.l2tp_session_id >> 24 & 0xFF);
	/* inner ETH header */
	memcpy(hdr->hdr + 48, data->mac_addr, 6); /* dst mac */
	hdr->hdr[60] = 0x08; /* Ether type */
	hdr->hdr[61] = 0x00;

	if(m_header.AddHeader(hdr_table) == false)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to add hdr with status: %d\n", hdr_table->hdr[0].status);
		free(hdr_table);
		return IPACM_FAILURE;
	}
	get_client_memptr(eth_client, index)->dl_first_pass_hdr_hdl[IPA_IP_v4] = hdr_table->hdr[0].hdr_hdl;
	IPACM_LOG(IPACM_LOG_DEBUG, "Installed first pass hdr: hdl %d\n", hdr_table->hdr[0].hdr_hdl);
	free(hdr_table);

	/* =========== install first pass hdr proc ctx ============= */
	size = sizeof(ipa_ioc_add_hdr_proc_ctx) + sizeof(ipa_hdr_proc_ctx_add);
	hdr_proc_ctx_table = (ipa_ioc_add_hdr_proc_ctx*)malloc(size);
	if(hdr_proc_ctx_table == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate memory.\n");
		return IPACM_FAILURE;
	}
	memset(hdr_proc_ctx_table, 0, size);

	hdr_proc_ctx_table->commit = 1;
	hdr_proc_ctx_table->num_proc_ctxs = 1;
	hdr_proc_ctx = &hdr_proc_ctx_table->proc_ctx[0];

	hdr_proc_ctx->type = IPA_HDR_PROC_L2TP_HEADER_ADD;
	hdr_proc_ctx->hdr_hdl = get_client_memptr(eth_client, index)->dl_first_pass_hdr_hdl[IPA_IP_v4];
	hdr_proc_ctx->l2tp_params.hdr_add_param.eth_hdr_retained = 0;
	hdr_proc_ctx->l2tp_params.hdr_add_param.input_ip_version = IPA_IP_v4;
	hdr_proc_ctx->l2tp_params.hdr_add_param.output_ip_version = IPA_IP_v6;
	if(m_header.AddHeaderProcCtx(hdr_proc_ctx_table) == false)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to add hdr proc ctx with status: %d\n", hdr_proc_ctx_table->proc_ctx[0].status);
		free(hdr_proc_ctx_table);
		return IPACM_FAILURE;
	}
	get_client_memptr(eth_client, index)->dl_first_pass_hdr_proc_ctx_hdl[IPA_IP_v4] =
		hdr_proc_ctx_table->proc_ctx[0].proc_ctx_hdl;
	IPACM_LOG(IPACM_LOG_DEBUG, "Installed first pass hdr proc ctx: hdl %d\n", hdr_proc_ctx_table->proc_ctx[0].proc_ctx_hdl);
	free(hdr_proc_ctx_table);

	/* =========== install first pass rt rules (match dst MAC then doing UCP) ============= */
	size = sizeof(ipa_ioc_add_rt_rule) + sizeof(ipa_rt_rule_add);
	rt_rule_table = (ipa_ioc_add_rt_rule*)malloc(size);
	if (rt_rule_table == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate memory.\n");
		return IPACM_FAILURE;
	}
	memset(rt_rule_table, 0, size);

	rt_rule_table->commit = 1;
	rt_rule_table->ip = IPA_IP_v4;
	rt_rule_table->num_rules = 1;

	strlcpy(rt_rule_table->rt_tbl_name, IPACM_Iface::ipacmcfg->rt_tbl_lan_v4.name,
		sizeof(rt_rule_table->rt_tbl_name));
	rt_rule_table->rt_tbl_name[IPA_RESOURCE_NAME_MAX-1] = 0;

	rt_rule = &rt_rule_table->rules[0];
	for(i = 0; i < iface_query->num_tx_props; i++)
	{
		if(tx_prop->tx[i].ip == IPA_IP_v4)
		{
			rt_rule->at_rear = false;
			rt_rule->status = -1;
			rt_rule->rt_rule_hdl = -1;
			rt_rule->rule.hashable = true;
			rt_rule->rule.hdr_hdl = 0;
			rt_rule->rule.hdr_proc_ctx_hdl =
				get_client_memptr(eth_client, index)->dl_first_pass_hdr_proc_ctx_hdl[IPA_IP_v4];
			rt_rule->rule.dst = IPA_CLIENT_DUMMY_CONS;

			memcpy(&rt_rule->rule.attrib, &tx_prop->tx[i].attrib, sizeof(rt_rule->rule.attrib));
			rt_rule->rule.attrib.attrib_mask |= IPA_FLT_DST_ADDR;
			rt_rule->rule.attrib.u.v4.dst_addr = data->ipv4_addr;
			rt_rule->rule.attrib.u.v4.dst_addr_mask = 0xFFFFFFFF;
			break;
		}
	}
	if(m_routing.AddRoutingRule(rt_rule_table) == false)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to add first pass rt rules.\n");
		free(rt_rule_table);
		return IPACM_FAILURE;
	}
	get_client_memptr(eth_client, index)->dl_first_pass_rt_rule_hdl =
		rt_rule_table->rules[0].rt_rule_hdl;
	free(rt_rule_table);

	/* =========== install second pass hdr (Ethernet header with L2TP tag = 18 bytes) ============= */
	size = sizeof(ipa_ioc_add_hdr) + sizeof(ipa_hdr_add);
	hdr_table = (ipa_ioc_add_hdr*)malloc(size);
	if(hdr_table == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate memory.\n");
		return IPACM_FAILURE;
	}
	memset(hdr_table, 0, size);

	hdr_table->commit = 1;
	hdr_table->num_hdrs = 1;
	hdr = &hdr_table->hdr[0];

	snprintf(hdr->name, sizeof(hdr->name), "vlan_%d_v6", info.vlan_id);

	hdr->type = IPA_HDR_L2_ETHERNET_II;
	hdr->is_partial = 0;
	for(i = 0; i < tx_prop->num_tx_props; i++)
	{
		if(tx_prop->tx[i].ip == IPA_IP_v6)
		{
			memset(&copy_hdr, 0, sizeof(copy_hdr));
			strlcpy(copy_hdr.name, tx_prop->tx[i].hdr_name,
				sizeof(copy_hdr.name));
			IPACM_LOG(IPACM_LOG_DEBUG, "Header name: %s in tx:%d\n", copy_hdr.name, i);
			if(m_header.CopyHeader(&copy_hdr) == false)
			{
				IPACM_LOG(IPACM_LOG_ERR, "Failed to get partial header.\n");
				free(hdr_table);
				return IPACM_FAILURE;
			}
			IPACM_LOG(IPACM_LOG_DEBUG, "Header length: %d\n", copy_hdr.hdr_len);
			hdr->hdr_len = copy_hdr.hdr_len;
			memcpy(hdr->hdr, copy_hdr.hdr, hdr->hdr_len);
			break;
		}
	}
	/* copy vlan client mac */
	memcpy(hdr->hdr, info.vlan_client_mac, 6);
	hdr->hdr[hdr->hdr_len - 3] = (uint8_t)info.vlan_id & 0xFF;
	hdr->hdr[hdr->hdr_len - 4] = (uint8_t)(info.vlan_id >> 8) & 0xFF;

	if(m_header.AddHeader(hdr_table) == false)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to add hdr with status: %d\n", hdr->status);
		free(hdr_table);
		return IPACM_FAILURE;
	}
	get_client_memptr(eth_client, index)->dl_second_pass_hdr_hdl = hdr->hdr_hdl;
	IPACM_LOG(IPACM_LOG_DEBUG, "Installed second pass hdr: hdl %d\n",
		get_client_memptr(eth_client, index)->dl_second_pass_hdr_hdl);
	free(hdr_table);

	/* =========== install second pass rt rules (match VLAN interface IPv6 address at dst client side) ============= */
	size = sizeof(ipa_ioc_add_rt_rule) + sizeof(ipa_rt_rule_add);
	rt_rule_table = (ipa_ioc_add_rt_rule*)malloc(size);
	if (rt_rule_table == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate memory.\n");
		return IPACM_FAILURE;
	}
	memset(rt_rule_table, 0, size);

	rt_rule_table->commit = 1;
	rt_rule_table->ip = IPA_IP_v6;
	rt_rule_table->num_rules = 1;

	strlcpy(rt_rule_table->rt_tbl_name, IPACM_Iface::ipacmcfg->rt_tbl_wan_v6.name, sizeof(rt_rule_table->rt_tbl_name));
	rt_rule_table->rt_tbl_name[IPA_RESOURCE_NAME_MAX-1] = '\0';

	rt_rule = &rt_rule_table->rules[0];
	for(i = 0; i < iface_query->num_tx_props; i++)
	{
		if(tx_prop->tx[i].ip == IPA_IP_v6)
		{
			rt_rule->at_rear = false;
			rt_rule->status = -1;
			rt_rule->rt_rule_hdl = -1;
			rt_rule->rule.hashable = true;
			rt_rule->rule.hdr_hdl = get_client_memptr(eth_client, index)->dl_second_pass_hdr_hdl;
			rt_rule->rule.hdr_proc_ctx_hdl = 0;
			rt_rule->rule.dst = tx_prop->tx[i].dst_pipe;

			memcpy(&rt_rule->rule.attrib, &tx_prop->tx[i].attrib, sizeof(rt_rule->rule.attrib));
			rt_rule->rule.attrib.attrib_mask |= IPA_FLT_DST_ADDR;
			memcpy(rt_rule->rule.attrib.u.v6.dst_addr, info.vlan_client_ipv6_addr,
				sizeof(rt_rule->rule.attrib.u.v6.dst_addr));
			memset(rt_rule->rule.attrib.u.v6.dst_addr_mask, 0xFF, sizeof(rt_rule->rule.attrib.u.v6.dst_addr_mask));
			break;
		}
	}
	if(m_routing.AddRoutingRule(rt_rule_table) == false)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to add second pass rt rules.\n");
		free(rt_rule_table);
		return IPACM_FAILURE;
	}
	get_client_memptr(eth_client, index)->dl_second_pass_rt_rule_hdl =
		rt_rule_table->rules[0].rt_rule_hdl;
	free(rt_rule_table);

	strlcpy(new_client_info.client_iface_name, data->iface_name, sizeof(new_client_info.client_iface_name));
	IPACM_Iface::ipacmcfg->l2tp_client.push_back(new_client_info);

	/* post IPA_ADD_L2TP_CLIENT event */
	memset(&evt_data, 0, sizeof(evt_data));
	data_all = (ipacm_event_data_all *)malloc(sizeof(ipacm_event_data_all));
	if(data_all == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to allocate memory for event data.\n");
		return IPACM_FAILURE;
	}
	strlcpy(data_all->iface_name, data->iface_name, sizeof(data_all->iface_name));
	evt_data.event = IPA_ADD_L2TP_CLIENT;
	evt_data.evt_data = data_all;
	IPACM_EvtDispatcher::PostEvt(&evt_data);

	return IPACM_SUCCESS;
}

/* install l2tp ul rules */
int IPACM_Lan::install_l2tp_ul_rules(ipacm_event_data_all *data, int index)
{
	int i, size;
	ipa_ioc_add_rt_rule* rt_rule_table;
	ipa_rt_rule_add *rt_rule;
	ipa_ioc_add_flt_rule_after *pFilteringTable;
	ipa_flt_rule_add *flt_rule_entry;
	l2tp_vlan_mapping_info info;
	l2tp_client_info new_client_info;

	if(tx_prop == NULL || rx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "No tx/rx prop.\n");
		return IPACM_FAILURE;
	}

	if(IPACM_Iface::ipacmcfg->get_vlan_l2tp_mapping(data->iface_name, info) == IPACM_FAILURE)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Fail to get vlan-l2tp mapping.\n");
		return IPACM_FAILURE;
	}

	if(l2tp_ul_hdr_proc_ctx_hdl == 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Ul hdr proc ctx was not installed.\n");
		return IPACM_FAILURE;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "Installing l2tp ul rt rules.\n");

	/* =========== install ul rt rule ============= */
	size = sizeof(ipa_ioc_add_rt_rule) + sizeof(ipa_rt_rule_add);
	rt_rule_table = (ipa_ioc_add_rt_rule*)malloc(size);
	if (rt_rule_table == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate memory.\n");
		return IPACM_FAILURE;
	}
	memset(rt_rule_table, 0, size);

	rt_rule_table->commit = 1;
	rt_rule_table->ip = IPA_IP_v6;
	rt_rule_table->num_rules = 1;

	strlcpy(rt_rule_table->rt_tbl_name, IPACM_Iface::ipacmcfg->rt_tbl_v6.name,
		sizeof(rt_rule_table->rt_tbl_name));
	rt_rule_table->rt_tbl_name[IPA_RESOURCE_NAME_MAX-1] = '\0';

	rt_rule = &rt_rule_table->rules[0];
	for(i = 0; i < iface_query->num_tx_props; i++)
	{
		if(tx_prop->tx[i].ip == IPA_IP_v6)
		{
			rt_rule->at_rear = false;
			rt_rule->status = -1;
			rt_rule->rt_rule_hdl = -1;
			rt_rule->rule.hashable = false;
			rt_rule->rule.hdr_hdl = 0;
			rt_rule->rule.hdr_proc_ctx_hdl =
				l2tp_ul_hdr_proc_ctx_hdl;
			rt_rule->rule.dst = IPA_CLIENT_DUMMY_CONS;

			memcpy(&rt_rule->rule.attrib, &tx_prop->tx[i].attrib, sizeof(rt_rule->rule.attrib));
			rt_rule->rule.attrib.attrib_mask |= IPA_FLT_DST_ADDR;
			memcpy(rt_rule->rule.attrib.u.v6.dst_addr, info.vlan_iface_ipv6_addr,
				sizeof(rt_rule->rule.attrib.u.v6.dst_addr));
			memset(rt_rule->rule.attrib.u.v6.dst_addr_mask, 0xFF,
				sizeof(rt_rule->rule.attrib.u.v6.dst_addr_mask));
			break;
		}
	}
	if(m_routing.AddRoutingRule(rt_rule_table) == false)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to add first pass rt rules.\n");
		free(rt_rule_table);
		return IPACM_FAILURE;
	}
	get_client_memptr(eth_client, index)->ul_first_pass_rt_rule_hdl =
		rt_rule_table->rules[0].rt_rule_hdl;
	free(rt_rule_table);

	IPACM_LOG(IPACM_LOG_DEBUG, "Installing l2tp ul flt rules.\n");

	/* =========== install ul flt rule ============= */
	size = sizeof(struct ipa_ioc_add_flt_rule_after) + sizeof(struct ipa_flt_rule_add);
	pFilteringTable = (struct ipa_ioc_add_flt_rule_after*)malloc(size);
	if (!pFilteringTable)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate ipa_ioc_add_flt_rule_after memory...\n");
		return IPACM_FAILURE;
	}
	memset(pFilteringTable, 0, size);

	pFilteringTable->commit = 1;
	pFilteringTable->ep = rx_prop->rx[0].src_pipe;
	pFilteringTable->ip = IPA_IP_v6;
	pFilteringTable->num_rules = 1;
	pFilteringTable->add_after_hdl = ipv6_icmp_flt_rule_hdl[0][0];

	if(false == m_routing.GetRoutingTable(&IPACM_Iface::ipacmcfg->rt_tbl_v6))
	{
		IPACM_LOG(IPACM_LOG_ERR, "m_routing.GetRoutingTable Failed.\n");
		free(pFilteringTable);
		return IPACM_FAILURE;
	}

	flt_rule_entry = &pFilteringTable->rules[0];
	flt_rule_entry->at_rear = 1;

	flt_rule_entry->rule.retain_hdr = 0;
	flt_rule_entry->rule.to_uc = 0;
	flt_rule_entry->rule.action = IPA_PASS_TO_ROUTING;
	flt_rule_entry->rule.eq_attrib_type = 0;
	flt_rule_entry->rule.rt_tbl_hdl = IPACM_Iface::ipacmcfg->rt_tbl_v6.hdl;
	flt_rule_entry->rule.hashable = false;

	memcpy(&flt_rule_entry->rule.attrib, &rx_prop->rx[0].attrib, sizeof(flt_rule_entry->rule.attrib));
	flt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_DST_ADDR;
	memcpy(flt_rule_entry->rule.attrib.u.v6.dst_addr, info.vlan_iface_ipv6_addr,
		sizeof(flt_rule_entry->rule.attrib.u.v6.dst_addr));
	memset(flt_rule_entry->rule.attrib.u.v6.dst_addr_mask, 0xFF,
		sizeof(flt_rule_entry->rule.attrib.u.v6.dst_addr_mask));
	flt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_NEXT_HDR;
	flt_rule_entry->rule.attrib.u.v6.next_hdr = 0x73;
	flt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_L2TP_INNER_IP_TYPE;
	flt_rule_entry->rule.attrib.type = 0x40;

	if(m_filtering.AddFilteringRuleAfter(pFilteringTable) == false)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to add l2tp ul flt rule.\n");
		free(pFilteringTable);
		return IPACM_FAILURE;
	}

	IPACM_Iface::ipacmcfg->increaseFltRuleCount(rx_prop->rx[0].src_pipe, IPA_IP_v6, 1);
	get_client_memptr(eth_client, index)->ul_first_pass_flt_rule_hdl =
		pFilteringTable->rules[0].flt_rule_hdl;
	free(pFilteringTable);
	return IPACM_SUCCESS;
}

/* uninstall l2tp rules */
int IPACM_Lan::uninstall_l2tp_rules(ipacm_event_data_all *data)
{
	int index;
	list<l2tp_client_info>::iterator it;
	ipacm_cmd_q_data evt_data;
	ipacm_event_data_all *data_all;

	index = get_eth_client_index(data->mac_addr);
	if(index == IPACM_INVALID_INDEX)
	{
		IPACM_LOG(IPACM_LOG_INFO, "Eth client not attached\n");
		return IPACM_SUCCESS;
	}

	if(is_l2tp_iface == false)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "This is not L2TP client.\n");
		return IPACM_SUCCESS;
	}

#ifdef IPA_L2TP_TUNNEL_UDP
	/* delete dl rules */
	if(data->iptype == IPA_IP_v4)
	{
			HandleNeighIpAddrDelEvt(
				get_client_memptr(eth_client, index)->ipv4_set,
				get_client_memptr(eth_client, index)->v4_addr,
				0,
				get_client_memptr(eth_client, index)->v6_addr);
			if(delete_eth_rtrules(index, IPA_IP_v4))
			{
				IPACM_LOG(IPACM_LOG_ERR, "Failed to delete first pass rt rule.\n");
				return IPACM_FAILURE;
			}
			get_client_memptr(eth_client, index)->ipv4_set = false;
			get_client_memptr(eth_client, index)->route_rule_set_v4 = false;
			if(get_client_memptr(eth_client, index)->dl_first_pass_hdr_proc_ctx_hdl[IPA_IP_v4] &&
				m_header.DeleteHeaderProcCtx(get_client_memptr(eth_client, index)->dl_first_pass_hdr_proc_ctx_hdl[IPA_IP_v4]) == false)
			{
				IPACM_LOG(IPACM_LOG_ERR, "Failed to delete first pass hdr proc ctx.\n");
				return IPACM_FAILURE;
			}
			get_client_memptr(eth_client, index)->dl_first_pass_hdr_proc_ctx_hdl[IPA_IP_v4] = 0;
			if(get_client_memptr(eth_client, index)->dl_first_pass_hdr_hdl[IPA_IP_v4] &&
				m_header.DeleteHeaderHdl(get_client_memptr(eth_client, index)->dl_first_pass_hdr_hdl[IPA_IP_v4]) == false)
			{
				IPACM_LOG(IPACM_LOG_ERR, "Failed to delete first pass hdr.\n");
				return IPACM_FAILURE;
			}
			get_client_memptr(eth_client, index)->dl_first_pass_hdr_hdl[IPA_IP_v4] = 0;
			get_client_memptr(eth_client, index)->ipv4_header_set = false;
			IPACM_LOG(IPACM_LOG_DEBUG, "client index: %d, ipv4_ul_first_pass_rules_set: %d, ipv4_header_set: %d, route_rule_set_v4: %d\n", index,
				get_client_memptr(eth_client, index)->ul_first_pass_rules_set, get_client_memptr(eth_client, index)->ipv4_header_set,
				get_client_memptr(eth_client, index)->route_rule_set_v4);
	}
	else if(data->iptype == IPA_IP_v6)
	{
			HandleNeighIpAddrDelEvt(0, 0,
				get_client_memptr(eth_client, index)->ipv6_set,
				get_client_memptr(eth_client, index)->v6_addr);
			if(handle_del_ipv6_addr(data))
			{
				IPACM_LOG(IPACM_LOG_ERR, "Failed to delete first pass rt rule.\n");
				return IPACM_FAILURE;
			}
			if(get_client_memptr(eth_client, index)->route_rule_set_v6 == 0 && get_client_memptr(eth_client, index)->ipv6_set == 0)
			{
				if(get_client_memptr(eth_client, index)->dl_first_pass_hdr_proc_ctx_hdl[IPA_IP_v6] &&
					m_header.DeleteHeaderProcCtx(get_client_memptr(eth_client, index)->dl_first_pass_hdr_proc_ctx_hdl[IPA_IP_v6]) == false)
				{
					IPACM_LOG(IPACM_LOG_ERR, "Failed to delete first pass hdr proc ctx.\n");
					return IPACM_FAILURE;
				}
				get_client_memptr(eth_client, index)->dl_first_pass_hdr_proc_ctx_hdl[IPA_IP_v6] = 0;
				if(get_client_memptr(eth_client, index)->dl_first_pass_hdr_hdl[IPA_IP_v6] &&
					m_header.DeleteHeaderHdl(get_client_memptr(eth_client, index)->dl_first_pass_hdr_hdl[IPA_IP_v6]) == false)
				{
					IPACM_LOG(IPACM_LOG_ERR, "Failed to delete first pass hdr.\n");
					return IPACM_FAILURE;
				}
				get_client_memptr(eth_client, index)->dl_first_pass_hdr_hdl[IPA_IP_v6] = 0;
				get_client_memptr(eth_client, index)->ipv6_header_set = false;
				IPACM_LOG(IPACM_LOG_DEBUG, "client index: %d, ipv6_ul_first_pass_rules_set: %d, ipv6_header_set: %d, route_rule_set_v6: %d\n", index,
					get_client_memptr(eth_client, index)->ul_first_pass_rules_set, get_client_memptr(eth_client, index)->ipv6_header_set,
					get_client_memptr(eth_client, index)->route_rule_set_v6);
			}
	}
	else if(data->iptype == IPA_IP_MAX)
	{
			/* clean up rules for both v4 and v6 */
			/* clean v4 rules */
			HandleNeighIpAddrDelEvt(
				get_client_memptr(eth_client, index)->ipv4_set,
				get_client_memptr(eth_client, index)->v4_addr,
				get_client_memptr(eth_client, index)->ipv6_set,
				get_client_memptr(eth_client, index)->v6_addr);
			if(delete_eth_rtrules(index, IPA_IP_v4))
			{
				IPACM_LOG(IPACM_LOG_ERR, "Failed to delete first pass rt rule.\n");
				return IPACM_FAILURE;
			}
			get_client_memptr(eth_client, index)->ipv4_set = false;
			get_client_memptr(eth_client, index)->route_rule_set_v4 = false;
			if(get_client_memptr(eth_client, index)->dl_first_pass_hdr_proc_ctx_hdl[IPA_IP_v4] &&
				m_header.DeleteHeaderProcCtx(get_client_memptr(eth_client, index)->dl_first_pass_hdr_proc_ctx_hdl[IPA_IP_v4]) == false)
			{
				IPACM_LOG(IPACM_LOG_ERR, "Failed to delete first pass hdr proc ctx.\n");
				return IPACM_FAILURE;
			}
			get_client_memptr(eth_client, index)->dl_first_pass_hdr_proc_ctx_hdl[IPA_IP_v4] = 0;
			if(get_client_memptr(eth_client, index)->dl_first_pass_hdr_hdl[IPA_IP_v4] &&
				m_header.DeleteHeaderHdl(get_client_memptr(eth_client, index)->dl_first_pass_hdr_hdl[IPA_IP_v4]) == false)
			{
				IPACM_LOG(IPACM_LOG_ERR, "Failed to delete first pass hdr.\n");
				return IPACM_FAILURE;
			}
			get_client_memptr(eth_client, index)->dl_first_pass_hdr_hdl[IPA_IP_v4] = 0;
			get_client_memptr(eth_client, index)->ipv4_header_set = false;
			IPACM_LOG(IPACM_LOG_DEBUG, "client index: %d, ipv4_ul_first_pass_rules_set: %d, ipv4_header_set: %d, route_rule_set_v4: %d\n", index,
				get_client_memptr(eth_client, index)->ul_first_pass_rules_set, get_client_memptr(eth_client, index)->ipv4_header_set,
				get_client_memptr(eth_client, index)->route_rule_set_v4);

			/* clean v6 rules */
			if(delete_eth_rtrules(index, IPA_IP_v6))
			{
				IPACM_LOG(IPACM_LOG_ERR, "Failed to delete first pass rt rule.\n");
				return IPACM_FAILURE;
			}
			get_client_memptr(eth_client, index)->ipv6_set = 0;
			if(get_client_memptr(eth_client, index)->route_rule_set_v6 == 0 && get_client_memptr(eth_client, index)->ipv6_set == 0)
			{
				if(get_client_memptr(eth_client, index)->dl_first_pass_hdr_proc_ctx_hdl[IPA_IP_v6] &&
					m_header.DeleteHeaderProcCtx(get_client_memptr(eth_client, index)->dl_first_pass_hdr_proc_ctx_hdl[IPA_IP_v6]) == false)
				{
					IPACM_LOG(IPACM_LOG_ERR, "Failed to delete first pass hdr proc ctx.\n");
					return IPACM_FAILURE;
				}
				get_client_memptr(eth_client, index)->dl_first_pass_hdr_proc_ctx_hdl[IPA_IP_v6] = 0;
				if(get_client_memptr(eth_client, index)->dl_first_pass_hdr_hdl[IPA_IP_v6] &&
					m_header.DeleteHeaderHdl(get_client_memptr(eth_client, index)->dl_first_pass_hdr_hdl[IPA_IP_v6]) == false)
				{
					IPACM_LOG(IPACM_LOG_ERR, "Failed to delete first pass hdr.\n");
					return IPACM_FAILURE;
				}
				get_client_memptr(eth_client, index)->dl_first_pass_hdr_hdl[IPA_IP_v6] = 0;
				get_client_memptr(eth_client, index)->ipv6_header_set = false;
				IPACM_LOG(IPACM_LOG_DEBUG, "client index: %d, ipv6_ul_first_pass_rules_set: %d, ipv6_header_set: %d, route_rule_set_v6: %d\n", index,
					get_client_memptr(eth_client, index)->ul_first_pass_rules_set, get_client_memptr(eth_client, index)->ipv6_header_set,
					get_client_memptr(eth_client, index)->route_rule_set_v6);
			}
	}

	if(get_client_memptr(eth_client, index)->ipv4_header_set == false && get_client_memptr(eth_client, index)->ipv6_header_set == false)
	{
		/* delete ul rules */
		if(get_client_memptr(eth_client, index)->ul_first_pass_rules_set == true)
		{
			if(m_filtering.DeleteFilteringHdls(&get_client_memptr(eth_client, index)->ul_first_pass_flt_rule_hdl, IPA_IP_v6, 1) == false)
			{
				IPACM_LOG(IPACM_LOG_ERR, "Failed to delete ul flt rule.\n");
				return IPACM_FAILURE;
			}
			get_client_memptr(eth_client, index)->ul_first_pass_flt_rule_hdl = 0;
			IPACM_Iface::ipacmcfg->decreaseFltRuleCount(rx_prop->rx[0].src_pipe, IPA_IP_v6, 1);

			if(m_routing.DeleteRoutingHdl(get_client_memptr(eth_client, index)->ul_first_pass_rt_rule_hdl, IPA_IP_v6) == false)
			{
				IPACM_LOG(IPACM_LOG_ERR, "Failed to delete ul rt rule.\n");
				return IPACM_FAILURE;
			}
			get_client_memptr(eth_client, index)->ul_first_pass_rt_rule_hdl = 0;
			get_client_memptr(eth_client, index)->ul_first_pass_rules_set = false;
		}
		for(; index < num_eth_client-1; index++)
		{
			memcpy(get_client_memptr(eth_client, index)->mac,
					 get_client_memptr(eth_client, (index + 1))->mac,
					 IPA_MAC_ADDR_SIZE * sizeof(uint8_t));
			int clt_indx = index;
			get_client_memptr(eth_client, clt_indx)->hdr_hdl_v4 = get_client_memptr(eth_client, (clt_indx + 1))->hdr_hdl_v4;
			get_client_memptr(eth_client, clt_indx)->hdr_hdl_v6 = get_client_memptr(eth_client, (clt_indx + 1))->hdr_hdl_v6;
			get_client_memptr(eth_client, clt_indx)->v4_addr = get_client_memptr(eth_client, (clt_indx + 1))->v4_addr;

			get_client_memptr(eth_client, clt_indx)->ipv4_set = get_client_memptr(eth_client, (clt_indx + 1))->ipv4_set;
			get_client_memptr(eth_client, clt_indx)->ipv6_set = get_client_memptr(eth_client, (clt_indx + 1))->ipv6_set;
			get_client_memptr(eth_client, clt_indx)->ipv4_header_set = get_client_memptr(eth_client, (clt_indx + 1))->ipv4_header_set;
			get_client_memptr(eth_client, clt_indx)->ipv6_header_set = get_client_memptr(eth_client, (clt_indx + 1))->ipv6_header_set;

			get_client_memptr(eth_client, clt_indx)->route_rule_set_v4 = get_client_memptr(eth_client, (clt_indx + 1))->route_rule_set_v4;
			get_client_memptr(eth_client, clt_indx)->route_rule_set_v6 = get_client_memptr(eth_client, (clt_indx + 1))->route_rule_set_v6;

#ifdef FEATURE_VLAN_MPDN
			get_client_memptr(eth_client, clt_indx)->vlan_id = get_client_memptr(eth_client, (clt_indx + 1))->vlan_id;
			get_client_memptr(eth_client, clt_indx)->client_backhaul_prefix[0] = get_client_memptr(eth_client, (clt_indx + 1))->client_backhaul_prefix[0];
			get_client_memptr(eth_client, clt_indx)->client_backhaul_prefix[1] = get_client_memptr(eth_client, (clt_indx + 1))->client_backhaul_prefix[1];
#endif

	        for (int num_v6=0;num_v6< get_client_memptr(eth_client, clt_indx)->ipv6_set;num_v6++)
		    {
			    get_client_memptr(eth_client, clt_indx)->v6_addr[num_v6][0] = get_client_memptr(eth_client, (clt_indx + 1))->v6_addr[num_v6][0];
			    get_client_memptr(eth_client, clt_indx)->v6_addr[num_v6][1] = get_client_memptr(eth_client, (clt_indx + 1))->v6_addr[num_v6][1];
			    get_client_memptr(eth_client, clt_indx)->v6_addr[num_v6][2] = get_client_memptr(eth_client, (clt_indx + 1))->v6_addr[num_v6][2];
			    get_client_memptr(eth_client, clt_indx)->v6_addr[num_v6][3] = get_client_memptr(eth_client, (clt_indx + 1))->v6_addr[num_v6][3];
	        }

			for (int tx_index = 0; tx_index < iface_query->num_tx_props; tx_index++)
			{
				get_client_memptr(eth_client, clt_indx)->eth_rt_hdl[tx_index].eth_rt_rule_hdl_v4 =
							get_client_memptr(eth_client, (clt_indx + 1))->eth_rt_hdl[tx_index].eth_rt_rule_hdl_v4;

				for(int num_v6=0;num_v6< get_client_memptr(eth_client, clt_indx)->route_rule_set_v6;num_v6++)
				{
				get_client_memptr(eth_client, clt_indx)->eth_rt_hdl[tx_index].eth_rt_rule_hdl_v6[num_v6] =
							get_client_memptr(eth_client, (clt_indx + 1))->eth_rt_hdl[tx_index].eth_rt_rule_hdl_v6[num_v6];
				get_client_memptr(eth_client, clt_indx)->eth_rt_hdl[tx_index].eth_rt_rule_hdl_v6_wan[num_v6] =
							get_client_memptr(eth_client, (clt_indx + 1))->eth_rt_hdl[tx_index].eth_rt_rule_hdl_v6_wan[num_v6];
				}
			}

			get_client_memptr(eth_client, clt_indx)->dl_first_pass_hdr_hdl[IPA_IP_v4] =
					get_client_memptr(eth_client, (clt_indx + 1))->dl_first_pass_hdr_hdl[IPA_IP_v4];
			get_client_memptr(eth_client, clt_indx)->dl_first_pass_hdr_hdl[IPA_IP_v6] =
					get_client_memptr(eth_client, (clt_indx + 1))->dl_first_pass_hdr_hdl[IPA_IP_v6];
			get_client_memptr(eth_client, clt_indx)->dl_first_pass_hdr_proc_ctx_hdl[IPA_IP_v4] =
					get_client_memptr(eth_client, (clt_indx + 1))->dl_first_pass_hdr_proc_ctx_hdl[IPA_IP_v4];
			get_client_memptr(eth_client, clt_indx)->dl_first_pass_hdr_proc_ctx_hdl[IPA_IP_v6] =
					get_client_memptr(eth_client, (clt_indx + 1))->dl_first_pass_hdr_proc_ctx_hdl[IPA_IP_v6];
			get_client_memptr(eth_client, clt_indx)->dl_first_pass_rt_rule_hdl = get_client_memptr(eth_client, (clt_indx + 1))->dl_first_pass_rt_rule_hdl;
			get_client_memptr(eth_client, clt_indx)->dl_second_pass_hdr_hdl = get_client_memptr(eth_client, (clt_indx + 1))->dl_second_pass_hdr_hdl;

			get_client_memptr(eth_client, clt_indx)->dl_second_pass_rt_rule_hdl = get_client_memptr(eth_client, (clt_indx + 1))->dl_second_pass_rt_rule_hdl;
			get_client_memptr(eth_client, clt_indx)->ul_first_pass_rt_rule_hdl = get_client_memptr(eth_client, (clt_indx + 1))->ul_first_pass_rt_rule_hdl;
			get_client_memptr(eth_client, clt_indx)->ul_first_pass_flt_rule_hdl = get_client_memptr(eth_client, (clt_indx + 1))->ul_first_pass_flt_rule_hdl;
			get_client_memptr(eth_client, clt_indx)->ul_first_pass_rules_set = get_client_memptr(eth_client, (clt_indx + 1))->ul_first_pass_rules_set;
			get_client_memptr(eth_client, clt_indx)->is_l2tp_client = get_client_memptr(eth_client, (clt_indx + 1))->is_l2tp_client;
		}
		num_eth_client--;
	}
#else
	HandleNeighIpAddrDelEvt(
			get_client_memptr(eth_client, index)->ipv4_set,
			get_client_memptr(eth_client, index)->v4_addr,
			get_client_memptr(eth_client, index)->ipv6_set,
			get_client_memptr(eth_client, index)->v6_addr);

	/* delete dl rules */
	if(m_routing.DeleteRoutingHdl(get_client_memptr(eth_client, index)->dl_first_pass_rt_rule_hdl, IPA_IP_v4) == false)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to delete first pass rt rule.\n");
		return IPACM_FAILURE;
	}

	if(m_routing.DeleteRoutingHdl(get_client_memptr(eth_client, index)->dl_second_pass_rt_rule_hdl, IPA_IP_v6) == false)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to delete second pass rt rule.\n");
		return IPACM_FAILURE;
	}

	if(m_header.DeleteHeaderProcCtx(get_client_memptr(eth_client, index)->dl_first_pass_hdr_proc_ctx_hdl[IPA_IP_v4]) == false)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to delete first pass hdr proc ctx.\n");
		return IPACM_FAILURE;
	}

	if(m_header.DeleteHeaderHdl(get_client_memptr(eth_client, index)->dl_first_pass_hdr_hdl[IPA_IP_v4]) == false)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to delete first pass hdr.\n");
		return IPACM_FAILURE;
	}

	if(m_header.DeleteHeaderHdl(get_client_memptr(eth_client, index)->dl_second_pass_hdr_hdl) == false)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to delete second pass hdr.\n");
		return IPACM_FAILURE;
	}

	/* delete ul rules */
	if(m_filtering.DeleteFilteringHdls(&get_client_memptr(eth_client, index)->ul_first_pass_flt_rule_hdl, IPA_IP_v6, 1) == false)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to delete ul flt rule.\n");
		return IPACM_FAILURE;
	}
	IPACM_Iface::ipacmcfg->decreaseFltRuleCount(rx_prop->rx[0].src_pipe, IPA_IP_v6, 1);

	if(m_routing.DeleteRoutingHdl(get_client_memptr(eth_client, index)->ul_first_pass_rt_rule_hdl, IPA_IP_v6) == false)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to delete ul rt rule.\n");
		return IPACM_FAILURE;
	}
	for(; index < num_eth_client-1; index++)
	{
		*get_client_memptr(eth_client, index) = *get_client_memptr(eth_client, index+1);
	}
	num_eth_client--;

	for(it = IPACM_Iface::ipacmcfg->l2tp_client.begin(); it != IPACM_Iface::ipacmcfg->l2tp_client.end(); it++)
	{
		if(strncmp(it->client_iface_name, data->iface_name, sizeof(it->client_iface_name)) == 0)
		{
			IPACM_Iface::ipacmcfg->l2tp_client.erase(it);
			break;
		}
	}

	/* post IPA_DEL_L2TP_CLIENT event */
	memset(&evt_data, 0, sizeof(evt_data));
	data_all = (ipacm_event_data_all *)malloc(sizeof(ipacm_event_data_all));
	if(data_all == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to allocate memory for event data.\n");
		return IPACM_FAILURE;
	}
	strlcpy(data_all->iface_name, data->iface_name, sizeof(data_all->iface_name));
	evt_data.event = IPA_DEL_L2TP_CLIENT;
	evt_data.evt_data = data_all;
	IPACM_EvtDispatcher::PostEvt(&evt_data);
#endif
	/* Del RM dependency */
	if(num_eth_client == 0)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "Netdev %s delete dependency\n", dev_name);
		if(tx_prop != NULL)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Dependency pipe: %d, rm index: %d\n", tx_prop->tx[0].dst_pipe, IPACM_Iface::ipacmcfg->ipa_client_rm_map_tbl[tx_prop->tx[0].dst_pipe]);
			IPACM_Iface::ipacmcfg->DelRmDepend(IPACM_Iface::ipacmcfg->ipa_client_rm_map_tbl[tx_prop->tx[0].dst_pipe]);
		}
	}

	return IPACM_SUCCESS;
}

int IPACM_Lan::install_l2tp_ul_hdr_proc_ctx()
{
	int size;
	ipa_ioc_add_hdr *hdr_table;
	ipa_hdr_add *hdr;
	ipa_ioc_add_hdr_proc_ctx *hdr_proc_ctx_table;
	ipa_hdr_proc_ctx_add *hdr_proc_ctx;

	if(l2tp_ul_hdr_proc_ctx_hdl)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "Ul hdr proc ctx already installed.\n");
		return IPACM_SUCCESS;
	}

	/* =========== install l2tp ul dummy header ============= */
	size = sizeof(ipa_ioc_add_hdr) + sizeof(ipa_hdr_add);
	hdr_table = (ipa_ioc_add_hdr*)malloc(size);
	if(hdr_table == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate memory.\n");
		return IPACM_FAILURE;
	}
	memset(hdr_table, 0, size);

	hdr_table->commit = 1;
	hdr_table->num_hdrs = 1;
	hdr = &hdr_table->hdr[0];
	snprintf(hdr->name, sizeof(hdr->name), "l2tp_ul");

	hdr->hdr_len = 4;
	hdr->type = IPA_HDR_L2_ETHERNET_II;
	hdr->is_partial = 0;

	if(m_header.AddHeader(hdr_table) == false)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to add hdr with status: %d\n", hdr_table->hdr[0].status);
		free(hdr_table);
		return IPACM_FAILURE;
	}
	l2tp_ul_dummy_hdr_hdl = hdr_table->hdr[0].hdr_hdl;
	IPACM_LOG(IPACM_LOG_DEBUG, "Installed l2tp ul hdr: hdl %d\n", l2tp_ul_dummy_hdr_hdl);
	free(hdr_table);

	/* =========== install l2tp ul hdr proc ctx ============= */
	size = sizeof(ipa_ioc_add_hdr_proc_ctx) + sizeof(ipa_hdr_proc_ctx_add);
	hdr_proc_ctx_table = (ipa_ioc_add_hdr_proc_ctx*)malloc(size);
	if(hdr_proc_ctx_table == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate memory.\n");
		return IPACM_FAILURE;
	}
	memset(hdr_proc_ctx_table, 0, size);

	hdr_proc_ctx_table->commit = 1;
	hdr_proc_ctx_table->num_proc_ctxs = 1;
	hdr_proc_ctx = &hdr_proc_ctx_table->proc_ctx[0];

	hdr_proc_ctx->type = IPA_HDR_PROC_L2TP_HEADER_REMOVE;
	hdr_proc_ctx->hdr_hdl = l2tp_ul_dummy_hdr_hdl;

#ifdef IPA_L2TP_TUNNEL_UDP
	hdr_proc_ctx->l2tp_params.hdr_remove_param.hdr_len_remove = 78;
	IPACM_LOG(IPACM_LOG_DEBUG, "Installed over udp: hdl %d\n", l2tp_ul_hdr_proc_ctx_hdl);
#else
	hdr_proc_ctx->l2tp_params.hdr_remove_param.hdr_len_remove = 62;
#endif
	hdr_proc_ctx->l2tp_params.hdr_remove_param.eth_hdr_retained = 0;
	if(m_header.AddHeaderProcCtx(hdr_proc_ctx_table) == false)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to add hdr proc ctx with status: %d\n", hdr_proc_ctx_table->proc_ctx[0].status);
		free(hdr_proc_ctx_table);
		return IPACM_FAILURE;
	}
	l2tp_ul_hdr_proc_ctx_hdl = hdr_proc_ctx_table->proc_ctx[0].proc_ctx_hdl;
	IPACM_LOG(IPACM_LOG_INFO, "Installed l2tp ul hdr proc ctx: hdl %d\n", l2tp_ul_hdr_proc_ctx_hdl);
	free(hdr_proc_ctx_table);

	return IPACM_SUCCESS;
}

/* install 96 byte header template and proc ctx points to header template */
int IPACM_Lan::install_l2tp_udp_dl_hdr_proc_ctx(int client_idx, uint16_t vlan_id, uint8_t *client_mac,
	uint32_t l2tp_session_id, uint8_t *vlan_client_mac, uint32_t *vlan_iface_ipv6_addr,
	uint32_t *vlan_client_ipv6_addr, uint16_t src_port, uint16_t dst_port, ipa_ip_type iptype)
{
	int i, size, index;
	ipa_ioc_add_hdr *hdr_table;
	ipa_hdr_add *hdr;
	ipa_ioc_copy_hdr copy_hdr;
	uint32_t vlan_iface_ipv6_addr_network[4], vlan_client_ipv6_addr_network[4];
	ipa_ioc_add_hdr_proc_ctx *hdr_proc_ctx_table;
	ipa_hdr_proc_ctx_add *hdr_proc_ctx;
	IPACM_LOG(IPACM_LOG_DEBUG, "client_index: %d, ipv4_header_set: %d, ipv6_header_set: %d\n",client_idx,
				 get_client_memptr(eth_client, client_idx)->ipv4_header_set,
				get_client_memptr(eth_client, client_idx)->ipv6_header_set);
	if((iptype == IPA_IP_v4 && get_client_memptr(eth_client, client_idx)->ipv4_header_set == true) ||
		(iptype == IPA_IP_v6 && get_client_memptr(eth_client, client_idx)->ipv6_header_set == true))
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "Header already installed for Iptype %d\n", iptype);
		return IPACM_SUCCESS;
	}

	size = sizeof(ipa_ioc_add_hdr) + sizeof(ipa_hdr_add);
	hdr_table = (ipa_ioc_add_hdr*)malloc(size);
	if(hdr_table == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate memory.\n");
		return IPACM_FAILURE;
	}
	memset(hdr_table, 0, size);

	hdr_table->commit = 1;
	hdr_table->num_hdrs = 1;
	hdr = &hdr_table->hdr[0];

	if(iptype == IPA_IP_v4)
	{
		snprintf(hdr->name, sizeof(hdr->name), "vlan_%d_l2tp_%d_v4", vlan_id, l2tp_session_id);
	}
	else
	{
		snprintf(hdr->name, sizeof(hdr->name), "vlan_%d_l2tp_%d_v6", vlan_id, l2tp_session_id);
	}

	hdr->hdr_len = 96;
	hdr->type = IPA_HDR_L2_ETHERNET_II;
	hdr->is_partial = 0;

	/* Update the VLAN header. */
	for(i = 0; i < tx_prop->num_tx_props; i++)
	{
		if(tx_prop->tx[i].ip == IPA_IP_v6)
		{
			memset(&copy_hdr, 0, sizeof(copy_hdr));
			strlcpy(copy_hdr.name, tx_prop->tx[i].hdr_name,
					sizeof(copy_hdr.name));
			IPACM_LOG(IPACM_LOG_DEBUG, "Header name: %s in tx:%d\n", copy_hdr.name, i);
			if(m_header.CopyHeader(&copy_hdr) == false)
			{
				IPACM_LOG(IPACM_LOG_ERR, "Failed to get partial header.\n");
				free(hdr_table);
				return IPACM_FAILURE;
			}
			IPACM_LOG(IPACM_LOG_DEBUG, "Header length: %d\n", copy_hdr.hdr_len);
			memcpy(hdr->hdr, copy_hdr.hdr, hdr->hdr_len);
			break;
		}
	}

	/* copy vlan client mac */
	memcpy(hdr->hdr, vlan_client_mac, 6);
	/* VLAN ID is 12 bits. So update accordingly. */
	hdr->hdr[15] = (uint8_t)vlan_id & 0xFF;
	hdr->hdr[14] = (uint8_t)(vlan_id >> 8) & 0x0F;

	/* Update IPv6 Version. */
	hdr->hdr[18] = 0x60;	/* version */
	hdr->hdr[24] = 0x11; /* next header = UDP */
	hdr->hdr[25] = 0x40; /* hop limit = 64 */
	for(i = 0; i < 4; i++)
	{
		vlan_iface_ipv6_addr_network[i] = htonl(vlan_iface_ipv6_addr[i]);
		vlan_client_ipv6_addr_network[i] = htonl(vlan_client_ipv6_addr[i]);
	}
	memcpy(hdr->hdr + 26, vlan_iface_ipv6_addr_network, 16); /* source IPv6 addr */
	memcpy(hdr->hdr + 42, vlan_client_ipv6_addr_network, 16); /* dest IPv6 addr */
	/* Update UDP source port and Destination Port*/
	*(uint16_t *)(&hdr->hdr[58]) = htons(src_port);
	*(uint16_t *)(&hdr->hdr[60]) = htons(dst_port);
	/* Update the UDP Version info. */
	*(uint32_t *)(&hdr->hdr[66]) = 0x0300;
	/* Updated the Session ID. */
	hdr->hdr[73] = (uint8_t)(l2tp_session_id & 0xFF); /* l2tp header */
	hdr->hdr[72] = (uint8_t)(l2tp_session_id >> 8 & 0xFF);
	hdr->hdr[71] = (uint8_t)(l2tp_session_id >> 16 & 0xFF);
	hdr->hdr[70] = (uint8_t)(l2tp_session_id >> 24 & 0xFF);

	/* inner ETH header */
	memcpy(hdr->hdr + 82, client_mac, 6); /* dst mac */
	if(iptype == IPA_IP_v4)
	{
		/* Update Inner Ether Type to 0x800.*/
		hdr->hdr[94] = 0x08;
		hdr->hdr[95] = 0x00;
	}
	else
	{
		/* Update Inner Ether Type to 0x86dd.*/
		hdr->hdr[94] = 0x86;
		hdr->hdr[95] = 0xdd;
	}

	if(m_header.AddHeader(hdr_table) == false)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to add hdr with status: %d\n", hdr_table->hdr[0].status);
		free(hdr_table);
		return IPACM_FAILURE;
	}
	get_client_memptr(eth_client, client_idx)->dl_first_pass_hdr_hdl[iptype] = hdr_table->hdr[0].hdr_hdl;
	IPACM_LOG(IPACM_LOG_DEBUG, "Installed l2tp udp dl hdr: hdl %d\n", hdr_table->hdr[0].hdr_hdl);
	free(hdr_table);
	/* =========== install l2tp dl hdr proc ctx ============= */
	size = sizeof(ipa_ioc_add_hdr_proc_ctx) + sizeof(ipa_hdr_proc_ctx_add);
	hdr_proc_ctx_table = (ipa_ioc_add_hdr_proc_ctx*)malloc(size);
	if(hdr_proc_ctx_table == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate memory.\n");
		return IPACM_FAILURE;
	}
	memset(hdr_proc_ctx_table, 0, size);

	hdr_proc_ctx_table->commit = 1;
	hdr_proc_ctx_table->num_proc_ctxs = 1;
	hdr_proc_ctx = &hdr_proc_ctx_table->proc_ctx[0];

	hdr_proc_ctx->type = IPA_HDR_PROC_L2TP_UDP_HEADER_ADD;
	hdr_proc_ctx->hdr_hdl = get_client_memptr(eth_client, client_idx)->dl_first_pass_hdr_hdl[iptype];
	/* eth header not retained for e2e cases, header template will have dst mac */
	hdr_proc_ctx->l2tp_params.hdr_add_param.eth_hdr_retained = 0;
	/* Boolean to indicate whether uC needs to perform second pass or not. */
	hdr_proc_ctx->l2tp_params.hdr_add_param.second_pass = 0;
	hdr_proc_ctx->l2tp_params.hdr_add_param.input_ip_version = iptype;
	hdr_proc_ctx->l2tp_params.hdr_add_param.output_ip_version = IPA_IP_v6;
	if(m_header.AddHeaderProcCtx(hdr_proc_ctx_table) == false)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to add hdr proc ctx with status: %d\n", hdr_proc_ctx_table->proc_ctx[0].status);
		free(hdr_proc_ctx_table);
		return IPACM_FAILURE;
	}
	get_client_memptr(eth_client, client_idx)->dl_first_pass_hdr_proc_ctx_hdl[iptype] =
		hdr_proc_ctx_table->proc_ctx[0].proc_ctx_hdl;
	IPACM_LOG(IPACM_LOG_DEBUG, "Installed l2tp udp dl hdr proc ctx: hdl %d\n", hdr_proc_ctx_table->proc_ctx[0].proc_ctx_hdl);
	free(hdr_proc_ctx_table);

	if(iptype == IPA_IP_v4)
	{
		get_client_memptr(eth_client, client_idx)->ipv4_header_set = true;
	}
	else if(iptype == IPA_IP_v6)
	{
		get_client_memptr(eth_client, client_idx)->ipv6_header_set = true;
	}
	index = get_eth_client_index(client_mac);
	if(index == IPACM_INVALID_INDEX)
	{
		/* copy client MAC */
		memcpy(get_client_memptr(eth_client, client_idx)->mac, client_mac,
			IPA_MAC_ADDR_SIZE * sizeof(uint8_t));
		get_client_memptr(eth_client, client_idx)->is_l2tp_client = true;
		num_eth_client++;
	}

	return IPACM_SUCCESS;
}

/* install l2tp dl rules */
/* install 96 byte header template
   install hdr proc ctx pointing to 96 byte header
   install dl routing rule points to hdr proc ctx
   implementation for both v4 and v6
   store header hdl, hdr proc ctx hdl, routing rule hdl for v4 and v6 */
int IPACM_Lan::install_l2tp_udp_dl_rules(ipacm_event_data_all *data, int index, ipa_ip_type iptype)
{
	l2tp_vlan_mapping_info info;
	uint32_t v6_prefix[2];
	uint8_t mac_addr[6]={0};

	if(tx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "No tx prop.\n");
		return IPACM_FAILURE;
	}

	if(IPACM_Iface::ipacmcfg->get_vlan_l2tp_mapping(data->iface_name, info) == IPACM_FAILURE)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Fail to get vlan-l2tp mapping.\n");
		return IPACM_FAILURE;
	}

	if(!info.vlan_id)
	{
		IPACM_LOG(IPACM_LOG_ERR, "VLAN id is not populated.\n");
		return IPACM_FAILURE;
	}

	if((info.vlan_id == 0 || info.vlan_id >= L2TP_BRIDGE_VLAN_ID_START) ||
		(memcmp(mac_addr, info.vlan_client_mac, sizeof(info.vlan_client_mac)) == 0) ||
		(info.vlan_iface_ipv6_addr[0] == 0 && info.vlan_iface_ipv6_addr[1] == 0 &&
		info.vlan_iface_ipv6_addr[2] == 0 && info.vlan_iface_ipv6_addr[3] == 0) ||
		(info.vlan_client_ipv6_addr[0] == 0 && info.vlan_client_ipv6_addr[1] == 0 &&
		info.vlan_client_ipv6_addr[2] == 0 && info.vlan_client_ipv6_addr[3] == 0))
	{
		IPACM_LOG(IPACM_LOG_ERR, "Error in params\n");
		IPACM_LOG(IPACM_LOG_ERR, "Vlan id : %d, mac : %02x:%02x:%02x:%02x:%02x:%02x\n", info.vlan_id, info.vlan_client_mac[0],
			info.vlan_client_mac[1],info.vlan_client_mac[2],info.vlan_client_mac[3],info.vlan_client_mac[4],info.vlan_client_mac[5]);
		IPACM_LOG(IPACM_LOG_ERR, "client v6 addr: 0x%08x:%08x:%08x:%08x and iface v6 addr 0x%08x:%08x:%08x:%08x\n", info.vlan_client_ipv6_addr[0],
			info.vlan_client_ipv6_addr[1],info.vlan_client_ipv6_addr[2],info.vlan_client_ipv6_addr[3],info.vlan_iface_ipv6_addr[0],
			info.vlan_iface_ipv6_addr[1],info.vlan_iface_ipv6_addr[2],info.vlan_iface_ipv6_addr[3]);
		return IPACM_FAILURE;
	}
	is_l2tp_iface = true;

	/* =========== install hdr template (Outer VLAN Header(18) + IPv6(40) + UDP(8) + L2TP(16) + inner ETH header(14) = 96 bytes) =========
	   =========== install first pass hdr proc ctx ============= */
	if(install_l2tp_udp_dl_hdr_proc_ctx(index, info.vlan_id, data->mac_addr, info.l2tp_session_id, info.vlan_client_mac,
		info.vlan_iface_ipv6_addr, info.vlan_client_ipv6_addr, info.src_port, info.dst_port, iptype) == IPACM_FAILURE)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to install l2tp udp dl hdr proc ctx\n");
		return IPACM_FAILURE;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "Got vlan id %d\n", info.l2tp_bridge_vlan_id);
	get_client_memptr(eth_client, index)->vlan_id = info.l2tp_bridge_vlan_id;
	/* Handle case when ETH toggle after L2TP session-PDN is up */
	if(IPACM_Wan::GetV6PrefixByVid(info.l2tp_bridge_vlan_id, v6_prefix))
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "Couldn't get prefix for vid: %d\n", info.l2tp_bridge_vlan_id);
	}
	else
	{
		get_client_memptr(eth_client, index)->client_backhaul_prefix[0] = v6_prefix[0];
		get_client_memptr(eth_client, index)->client_backhaul_prefix[1] = v6_prefix[1];
	}

	if(iptype == IPA_IP_v4)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "construct ETH header and route rules \n");
		/* Associate with IP and construct RT-rule */
		if(handle_eth_client_ipaddr(data) == IPACM_FAILURE)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Failed handle_eth_client_ipaddr, continue\n");
			return IPACM_FAILURE;
		}
		if(handle_eth_client_route_rule(data->mac_addr, iptype))
		{
			IPACM_LOG(IPACM_LOG_ERR, "Failed to install route rule for iptype %d\n", iptype);
			return IPACM_FAILURE;
		}
	}
	else
	{
		if((get_client_memptr(eth_client, index)->client_backhaul_prefix[0] == data->ipv6_addr[0]) &&
				(get_client_memptr(eth_client, index)->client_backhaul_prefix[1] == data->ipv6_addr[1]))
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "construct ETH header and route rules \n");
			/* Associate with IP and construct RT-rule */
			if(handle_eth_client_ipaddr(data) == IPACM_FAILURE)
			{
				IPACM_LOG(IPACM_LOG_ERR, "Failed handle_eth_client_ipaddr, continue\n");
				return IPACM_FAILURE;
			}
			IPACM_LOG(IPACM_LOG_DEBUG, "Neighbor received after conntrack. Installing Route rules now...\n");
			if(handle_eth_client_route_rule(data->mac_addr, iptype, info.l2tp_bridge_vlan_id))
			{
				IPACM_LOG(IPACM_LOG_ERR, "Failed to install route rule for iptype %d\n", iptype);
				return IPACM_FAILURE;
			}
		}
		else
		{
			if(handle_neigh_cache_ops(NEIGH_CLIENT_ADD, data) != IPACM_SUCCESS)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Failed to add data in neigh cache\n");
				return IPACM_FAILURE;
			}
		}
	}

	return IPACM_SUCCESS;
}

/* install ul first pass routing rule and store its handle*/
int IPACM_Lan::install_l2tp_udp_ul_rt_rule(int client_idx, uint32_t *vlan_iface_ipv6_addr)
{
	int i, size;
	ipa_ioc_add_rt_rule* rt_rule_table;
	ipa_rt_rule_add *rt_rule;

	if(l2tp_ul_hdr_proc_ctx_hdl == 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Ul hdr proc ctx was not installed.\n");
		return IPACM_FAILURE;
	}

	size = sizeof(ipa_ioc_add_rt_rule) + sizeof(ipa_rt_rule_add);
	rt_rule_table = (ipa_ioc_add_rt_rule*)malloc(size);
	if (rt_rule_table == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate memory.\n");
		return IPACM_FAILURE;
	}
	memset(rt_rule_table, 0, size);

	rt_rule_table->commit = 1;
	rt_rule_table->ip = IPA_IP_v6;
	rt_rule_table->num_rules = 1;

	strlcpy(rt_rule_table->rt_tbl_name, IPACM_Iface::ipacmcfg->rt_tbl_v6.name,
		sizeof(rt_rule_table->rt_tbl_name));
	rt_rule_table->rt_tbl_name[IPA_RESOURCE_NAME_MAX-1] = '\0';

	rt_rule = &rt_rule_table->rules[0];
	for(i = 0; i < iface_query->num_tx_props; i++)
	{
		if(tx_prop->tx[i].ip == IPA_IP_v6)
		{
			rt_rule->at_rear = false;
			rt_rule->status = -1;
			rt_rule->rt_rule_hdl = -1;
			rt_rule->rule.hashable = false;
			rt_rule->rule.hdr_hdl = 0;
			rt_rule->rule.hdr_proc_ctx_hdl =
				l2tp_ul_hdr_proc_ctx_hdl;
			rt_rule->rule.dst = IPA_CLIENT_DUMMY_CONS;

			memcpy(&rt_rule->rule.attrib, &tx_prop->tx[i].attrib, sizeof(rt_rule->rule.attrib));
			rt_rule->rule.attrib.attrib_mask |= IPA_FLT_DST_ADDR;
			memcpy(rt_rule->rule.attrib.u.v6.dst_addr, vlan_iface_ipv6_addr,
				sizeof(rt_rule->rule.attrib.u.v6.dst_addr));
			memset(rt_rule->rule.attrib.u.v6.dst_addr_mask, 0xFF,
				sizeof(rt_rule->rule.attrib.u.v6.dst_addr_mask));
			break;
		}
	}
	if(m_routing.AddRoutingRule(rt_rule_table) == false)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to add first pass rt rules.\n");
		free(rt_rule_table);
		return IPACM_FAILURE;
	}
	get_client_memptr(eth_client, client_idx)->ul_first_pass_rt_rule_hdl =
		rt_rule_table->rules[0].rt_rule_hdl;
	free(rt_rule_table);
	return IPACM_SUCCESS;
}

/* install ul first pass filtering rule and store its handle */
int IPACM_Lan::install_l2tp_udp_ul_flt_rule(int client_idx, uint32_t *vlan_iface_ipv6_addr,
	uint16_t src_port, uint16_t dst_port)
{
	int size;
	ipa_ioc_add_flt_rule_after *pFilteringTable;
	ipa_flt_rule_add *flt_rule_entry;

	if(rx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "No rx prop.\n");
		return IPACM_FAILURE;
	}
	size = sizeof(struct ipa_ioc_add_flt_rule_after) + sizeof(struct ipa_flt_rule_add);
	pFilteringTable = (struct ipa_ioc_add_flt_rule_after*)malloc(size);
	if (!pFilteringTable)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate ipa_ioc_add_flt_rule_after memory...\n");
		return IPACM_FAILURE;
	}
	memset(pFilteringTable, 0, size);

	pFilteringTable->commit = 1;
	pFilteringTable->ep = rx_prop->rx[0].src_pipe;
	pFilteringTable->ip = IPA_IP_v6;
	pFilteringTable->num_rules = 1;
	pFilteringTable->add_after_hdl = l2tp_udp_dflt_flt_tule_offset;

	if(false == m_routing.GetRoutingTable(&IPACM_Iface::ipacmcfg->rt_tbl_v6))
	{
		IPACM_LOG(IPACM_LOG_ERR, "m_routing.GetRoutingTable Failed.\n");
		free(pFilteringTable);
		return IPACM_FAILURE;
	}

	flt_rule_entry = &pFilteringTable->rules[0];
	flt_rule_entry->at_rear = 1;

	flt_rule_entry->rule.retain_hdr = 0;
	flt_rule_entry->rule.to_uc = 0;
	flt_rule_entry->rule.action = IPA_PASS_TO_ROUTING;
	flt_rule_entry->rule.eq_attrib_type = 0;
	flt_rule_entry->rule.rt_tbl_hdl = IPACM_Iface::ipacmcfg->rt_tbl_v6.hdl;
	flt_rule_entry->rule.hashable = false;

	memcpy(&flt_rule_entry->rule.attrib, &rx_prop->rx[0].attrib, sizeof(flt_rule_entry->rule.attrib));
	flt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_DST_ADDR;
	memcpy(flt_rule_entry->rule.attrib.u.v6.dst_addr, vlan_iface_ipv6_addr,
		sizeof(flt_rule_entry->rule.attrib.u.v6.dst_addr));
	memset(flt_rule_entry->rule.attrib.u.v6.dst_addr_mask, 0xFF,
		sizeof(flt_rule_entry->rule.attrib.u.v6.dst_addr_mask));

	flt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_DST_PORT;
	flt_rule_entry->rule.attrib.dst_port = src_port;

	flt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_SRC_PORT;
	flt_rule_entry->rule.attrib.src_port = dst_port;

	flt_rule_entry->rule.attrib.attrib_mask |= IPA_FLT_NEXT_HDR;
	flt_rule_entry->rule.attrib.u.v6.next_hdr = (uint8_t)IPACM_FIREWALL_IPPROTO_UDP;

	if(m_filtering.AddFilteringRuleAfter(pFilteringTable) == false)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to add l2tp ul flt rule.\n");
		free(pFilteringTable);
		return IPACM_FAILURE;
	}

	IPACM_Iface::ipacmcfg->increaseFltRuleCount(rx_prop->rx[0].src_pipe, IPA_IP_v6, 1);
	get_client_memptr(eth_client, client_idx)->ul_first_pass_flt_rule_hdl =
		pFilteringTable->rules[0].flt_rule_hdl;
	free(pFilteringTable);
	return IPACM_SUCCESS;
}

/* install l2tp ul rules */
/* install first pass routing rule and store its handle
 * install first pass filtering rule and store its handle
 * install flt/rt only when ul hdr proc ctx is installed
 */
int IPACM_Lan::install_l2tp_udp_ul_rules(ipacm_event_data_all *data, int index)
{
	l2tp_vlan_mapping_info info;

	if(tx_prop == NULL || rx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "No tx/rx prop.\n");
		return IPACM_FAILURE;
	}

	if(IPACM_Iface::ipacmcfg->get_vlan_l2tp_mapping(data->iface_name, info) == IPACM_FAILURE)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Fail to get vlan-l2tp mapping.\n");
		return IPACM_FAILURE;
	}

	if(l2tp_ul_hdr_proc_ctx_hdl == 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Ul hdr proc ctx was not installed.\n");
		return IPACM_FAILURE;
	}

	if(get_client_memptr(eth_client, index)->ul_first_pass_rules_set)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "l2tp ul flt rules, already installed\n");
		return IPACM_SUCCESS;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "Installing l2tp ul rt rules.\n");

	/* =========== install ul rt rule ============= */
	if(install_l2tp_udp_ul_rt_rule(index, info.vlan_iface_ipv6_addr) == IPACM_FAILURE)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to install l2tp udp ul rt rule\n");
		return IPACM_FAILURE;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "Installing l2tp ul flt rules.\n");

	/* =========== install ul flt rule ============= */
	if(install_l2tp_udp_ul_flt_rule(index, info.vlan_iface_ipv6_addr, info.src_port, info.dst_port) == IPACM_FAILURE)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to install l2tp udp ul flt rule\n");
		return IPACM_FAILURE;
	}

	get_client_memptr(eth_client, index)->ul_first_pass_rules_set = true;

	return IPACM_SUCCESS;
}
#endif

int IPACM_Lan::post_lan_up_event(const ipacm_event_data_addr* data) const
{
	ipacm_cmd_q_data evt_data;
	ipacm_event_iface_up* info;

	evt_data.evt_data = malloc(sizeof(ipacm_event_iface_up));
	if (evt_data.evt_data == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to allocate memory\n");
		return -ENOMEM;
	}

	info = static_cast<ipacm_event_iface_up*>(evt_data.evt_data);
	memcpy(info->ifname, dev_name, IF_NAME_LEN);

	switch (data->iptype)
	{
	case IPA_IP_v4:
		info->ipv4_addr = data->ipv4_addr;
		info->addr_mask = IPACM_Iface::ipacmcfg->private_subnet_table[0].subnet_mask;
		evt_data.event = IPA_HANDLE_LAN_WLAN_UP;

		IPACM_LOG(IPACM_LOG_DEBUG, "posting client interface up for IPv4 with below information\n");
		IPACM_LOG(IPACM_LOG_DEBUG, "IPv4 address:0x%x, IPv4 address mask:0x%x\n", info->ipv4_addr, info->addr_mask);
		break;
	case IPA_IP_v6:
		memcpy(info->ipv6_addr, data->ipv6_addr, sizeof(info->ipv6_addr));
		evt_data.event = IPA_HANDLE_LAN_WLAN_UP_V6;

		IPACM_LOG(IPACM_LOG_DEBUG, "posting client interface up for IPv6 with below information\n");
		IPACM_LOG(IPACM_LOG_DEBUG, "IPv6 address:0x%x%x%x%x\n",
			info->ipv6_addr[0], info->ipv6_addr[1], info->ipv6_addr[2], info->ipv6_addr[3]);
		break;
	default:
		IPACM_LOG(IPACM_LOG_ERR, "Unsupported IP type %d\n", data->iptype);
		return -EINVAL;
	}

	IPACM_EvtDispatcher::PostEvt(&evt_data);
	return 0;
}

void IPACM_Lan::HandleNeighIpAddrAddEvt(ipacm_event_data_all *data)
{
	switch (data->iptype)
	{
	case IPA_IP_v4:
		CtList->HandleNeighIpAddrAddEvt(data);
		break;

	case IPA_IP_v6:
	{
		if(IPACM_Iface::ipacmcfg->ipacm_mpdn_enable)
		{
			CtList->HandleNeighIpAddrAddEvt_v6(data);
			break;
		}
	}

	default:
		IPACM_LOG(IPACM_LOG_ERR, "Not supported IP type %d\n", data->iptype);
	}
}

void IPACM_Lan::HandleNeighIpAddrDelEvt(bool ipv4_set, uint32_t ipv4_addr,
	int ipv6_set, const uint32_t ipv6_addr[IPV6_NUM_ADDR][IPA_IPV6_ADDR_SIZE_IN_WORDS])
{
	if (ipv4_set)
	{
		CtList->HandleNeighIpAddrDelEvt(ipv4_addr);
	}

	if(IPACM_Iface::ipacmcfg->ipacm_mpdn_enable)
	{
		for (int i = 0; i < ipv6_set; ++i)
		{
			CtList->HandleNeighIpAddrDelEvt_v6(Ipv6IpAddress(ipv6_addr[i], false));
		}
	}
}

int IPACM_Lan::construct_mtu_rule(struct ipa_flt_rule *rule, ipa_ip_type iptype, uint16_t mtu)
{
	int i, len, num, res = IPACM_SUCCESS;
	int fd;
	ipa_ioc_generate_flt_eq flt_eq;

	if (rule == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "rule is empty\n");
		return IPACM_FAILURE;
	}

	if (mtu == 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "mtu is uninitialized\n");
		return IPACM_FAILURE;
	}

	if (iptype >= IPA_IP_MAX)
	{
		IPACM_LOG(IPACM_LOG_ERR, "invalid iptype\n");
		return IPACM_FAILURE;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "Constructing MTU rule for iptype = %d\n", iptype);

	rule->eq_attrib_type = 1;
	rule->eq_attrib.rule_eq_bitmap = 0;
	rule->action = IPA_PASS_TO_EXCEPTION;

	/* generate eq */
	memset(&flt_eq, 0, sizeof(flt_eq));
	memcpy(&flt_eq.attrib, &rule->attrib, sizeof(flt_eq.attrib));
	flt_eq.ip = iptype;

	fd = open(IPA_DEVICE_NAME, O_RDWR);
	if (fd < 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed opening %s.\n", IPA_DEVICE_NAME);
		return IPACM_FAILURE;
	}

	if (0 != ioctl(fd, IPA_IOC_GENERATE_FLT_EQ, &flt_eq)) //define and cpy attribute to this struct
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to get eq_attrib\n");
		res = IPACM_FAILURE;
		goto fail;
	}
	memcpy(&rule->eq_attrib,
		&flt_eq.eq_attrib, sizeof(rule->eq_attrib));

	//add IHL offsets
	rule->eq_attrib.rule_eq_bitmap |= (1<<10);
	rule->eq_attrib.num_ihl_offset_range_16 = 1;
	if (iptype == IPA_IP_v4)
	{
		rule->eq_attrib.ihl_offset_range_16[0].offset = 0x82;
		rule->eq_attrib.ihl_offset_range_16[0].range_low = mtu + 1;
	}
	else
	{
		rule->eq_attrib.ihl_offset_range_16[0].offset = 0x84;
		//v6 uses payload length which doesnt include v6 header
		rule->eq_attrib.ihl_offset_range_16[0].range_low = mtu + 1 - IPV6_HEADER_SIZE;
	}


	rule->eq_attrib.ihl_offset_range_16[0].range_high = UINT16_MAX; //0xFFFF

fail:
	close(fd);
	return res;
}

/* add 1st private subnet mtu rule */
int IPACM_Lan::add_mtu_rule_v4_default_pdn(uint32_t pipe_idx)
{
	struct ipa_flt_rule_add flt_rule_entry;
	uint16_t mtu = 0;
	ipa_ioc_add_flt_rule_after *m_pFilteringTable;

	if(private_fl_rule_hdl[pipe_idx][IPACM_Iface::ipacmcfg->ipa_num_private_subnet])
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "deleting old v4 MTU rule\n");
		if (m_filtering.DeleteFilteringHdls(&private_fl_rule_hdl[pipe_idx][IPACM_Iface::ipacmcfg->ipa_num_private_subnet], IPA_IP_v4, 1) == false)
			IPACM_LOG(IPACM_LOG_ERR, "Error deleting default MTU rule for private subnet, \n");
		private_fl_rule_hdl[pipe_idx][IPACM_Iface::ipacmcfg->ipa_num_private_subnet] = 0;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "adding IPv4 MTU Rule\n");

	if (rx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "No rx properties registered for iface %s\n", dev_name);
		return IPACM_SUCCESS;
	}

	if (IPACM_Iface::ipacmcfg->ipa_num_private_subnet == 0)
	{
		IPACM_LOG(IPACM_LOG_INFO, "No private subnet registered\n");
		return IPACM_SUCCESS;
	}

	mtu = IPACM_Wan::queryMTU(ipa_if_num, IPA_IP_v4);
	IPACM_LOG(IPACM_LOG_DEBUG, "mtu = %d\n", mtu);

	if (mtu == 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "failed to query MTU\n");
		return IPACM_SUCCESS;
	}

	m_pFilteringTable = (struct ipa_ioc_add_flt_rule_after *)
		 calloc(1, sizeof(struct ipa_ioc_add_flt_rule_after) + sizeof(struct ipa_flt_rule_add));
	if (!m_pFilteringTable)
	{
		perror("Error Locate ipa_flt_rule_add memory...\n");
		IPACM_LOG(IPACM_LOG_ERR, "Error Locate ipa_flt_rule_add memory...\n");
		return IPACM_FAILURE;
	}
	m_pFilteringTable->commit = 1;
	m_pFilteringTable->ep = rx_prop->rx[pipe_idx*2].src_pipe;
	m_pFilteringTable->add_after_hdl =  private_fl_rule_hdl[pipe_idx][0];
	m_pFilteringTable->ip = IPA_IP_v4;
	m_pFilteringTable->num_rules = 1;

	memset(&flt_rule_entry, 0, sizeof(struct ipa_flt_rule_add));
	flt_rule_entry.at_rear = true;
	flt_rule_entry.rule.retain_hdr = 1;
	flt_rule_entry.flt_rule_hdl = -1;
	flt_rule_entry.status = -1;
#ifdef FEATURE_IPA_V3
	flt_rule_entry.rule.hashable = true;
#endif

	memcpy(&flt_rule_entry.rule.attrib, &rx_prop->rx[pipe_idx*2].attrib, sizeof(flt_rule_entry.rule.attrib));
	flt_rule_entry.rule.attrib.attrib_mask |= IPA_FLT_SRC_ADDR;
	flt_rule_entry.rule.attrib.u.v4.src_addr_mask = IPACM_Iface::ipacmcfg->private_subnet_table[0].subnet_mask;
	flt_rule_entry.rule.attrib.u.v4.src_addr = IPACM_Iface::ipacmcfg->private_subnet_table[0].subnet_addr;

	if (construct_mtu_rule(&flt_rule_entry.rule, IPA_IP_v4, mtu))
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to add MTU filtering rule.\n");
		free(m_pFilteringTable);
		return IPACM_FAILURE;
	}
	memcpy(&(m_pFilteringTable->rules[0]), &flt_rule_entry, sizeof(struct ipa_flt_rule_add));

	if (false == m_filtering.AddFilteringRuleAfter(m_pFilteringTable))
	{
		IPACM_LOG(IPACM_LOG_ERR, "Error Adding RuleTable(0) to Filtering, aborting...\n");
		free(m_pFilteringTable);
		return IPACM_FAILURE;
	}
	IPACM_Iface::ipacmcfg->increaseFltRuleCount(rx_prop->rx[pipe_idx*2].src_pipe, IPA_IP_v4, 1);

	/* save the handle for delete (MTU rule is always the last private subnet hdl for single PDN) */
	private_fl_rule_hdl[pipe_idx][IPACM_Iface::ipacmcfg->ipa_num_private_subnet] = m_pFilteringTable->rules[0].flt_rule_hdl;
	free(m_pFilteringTable);

	return IPACM_SUCCESS;
}

#if defined (FEATURE_IPA_V3) && defined(FEATURE_VLAN_MPDN)
int IPACM_Lan::handle_mpdn_ul_xlat_filter_rule(ipacm_ext_prop * prop,
				ipa_ip_type iptype, int pdn_mux_id, uint16_t vlan_id)
{
	int len = 0, fd, ret = IPACM_SUCCESS;
	ipa_flt_rule_add flt_rule_entry;
	ipa_ioc_add_flt_rule_after *pFilteringTable = NULL;
	ipa_fltr_installed_notif_req_msg_v01 flt_index;
	int i, cnt, entry_idx = 0, prev =0, curr =0, pos, idx_q6 = 0;
	int j, idx = 0;
	uint16_t value = 0, mask = 0;
	int xlat_pdn_ctx_id;
	ipa_bridge_vlan_mapping_info mapping_info;

	IPACM_LOG(IPACM_LOG_DEBUG, "Set modem UL flt rules for xlat mode in MPDN config with vlan: %d\n", vlan_id);

	if (iptype != IPA_IP_v4 || !modem_ul_v4_set[0])
	{
		IPACM_LOG(IPACM_LOG_ERR, "Invalid params\n");
		return IPACM_FAILURE;
	}

	if(prop == NULL || prop->num_ext_props <= 0)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "No extended property.\n");
		return IPACM_FAILURE;
	}
	else if (prop->num_ext_props > MAX_WAN_UL_FILTER_RULES)
	{
		IPACM_LOG(IPACM_LOG_INFO, "number of modem UL rules > MAX_WAN_UL_FILTER_RULES, aborting...\n");
		return IPACM_FAILURE;
	}

	fd = open(IPA_DEVICE_NAME, O_RDWR);
	if (0 == fd)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed opening %s.\n", IPA_DEVICE_NAME);
		ret = IPACM_FAILURE;
		goto fail;
	}

	xlat_pdn_ctx_id = get_pdn_xlat_ctx(pdn_mux_id, vlan_id);
	if (xlat_pdn_ctx_id == IPACM_FAILURE)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "pdn not added in xlat ctx \n");
		ret = IPACM_FAILURE;
		goto fail;
	}


	IPACM_LOG(IPACM_LOG_DEBUG, "Number of - xlat rules : %d \n", prop->num_v4_xlat_props);

	for (j = 0; j < rx_prop->num_rx_props / 2 && j < IPA_MAX_NUM_PROPS; j++)
	{
		curr = prev = idx_q6 = entry_idx = 0;
		idx = j * 2;
		IPACM_LOG(IPACM_LOG_DEBUG, "Install XLAT rules at idx %d\n", idx);
		memset(&flt_index, 0, sizeof(flt_index));
		flt_index.source_pipe_index = ioctl(fd, IPA_IOC_QUERY_EP_MAPPING, rx_prop->rx[idx].src_pipe);
		flt_index.install_status = IPA_QMI_RESULT_SUCCESS_V01;
		flt_index.rule_id_ex_valid = 1;
		flt_index.rule_id_ex_len = prop->num_v4_xlat_props;
		flt_index.embedded_pipe_index_valid = 1;
		flt_index.embedded_pipe_index = ioctl(fd, IPA_IOC_QUERY_EP_MAPPING, IPA_CLIENT_APPS_LAN_WAN_PROD);
		flt_index.retain_header_valid = 1;
		flt_index.retain_header = 0;
		flt_index.embedded_call_mux_id_valid = 1;
		flt_index.embedded_call_mux_id = pdn_mux_id;

		IPACM_LOG(IPACM_LOG_DEBUG, "flt_index: src pipe: %d, num of rules: %d, ebd pipe: %d, mux id: %d\n",
			flt_index.source_pipe_index, flt_index.rule_id_ex_len,
			flt_index.embedded_pipe_index, flt_index.embedded_call_mux_id);

		len = sizeof(struct ipa_ioc_add_flt_rule_after) + prop->num_v4_xlat_props*sizeof(struct ipa_flt_rule_add);
		pFilteringTable = (struct ipa_ioc_add_flt_rule_after*)malloc(len);
		if (pFilteringTable == NULL)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Error Locate ipa_flt_rule_add memory...\n");
			ret = IPACM_FAILURE;
			goto fail;
		}
		memset(pFilteringTable, 0, len);

		pFilteringTable->commit = 1;
		pFilteringTable->ep = rx_prop->rx[idx].src_pipe;
		pFilteringTable->ip = iptype;
		pFilteringTable->num_rules = 0;

		memset(&flt_rule_entry, 0, sizeof(struct ipa_flt_rule_add)); // Zero All Fields
		flt_rule_entry.at_rear = true;
		flt_rule_entry.flt_rule_hdl = -1;
		flt_rule_entry.status = -1;
		flt_rule_entry.rule.retain_hdr = 0;
		flt_rule_entry.rule.to_uc = 0;
		flt_rule_entry.rule.eq_attrib_type = 1;
		flt_rule_entry.rule.action = IPA_PASS_TO_SRC_NAT;
		flt_rule_entry.rule.set_metadata = false;

		IPACM_LOG(IPACM_LOG_DEBUG, "filter rule count :%d\n",
			IPACM_Iface::ipacmcfg->getFltRuleCount(rx_prop->rx[idx].src_pipe, iptype));

		for(cnt=0; cnt < prop->num_ext_props; cnt++)
		{
			if (prop->prop[cnt].is_xlat_rule)
			{
				memcpy(&flt_rule_entry.rule.eq_attrib,
							 &prop->prop[cnt].eq_attrib,
							 sizeof(prop->prop[cnt].eq_attrib));
				flt_rule_entry.rule.rt_tbl_idx = prop->prop[cnt].rt_tbl_idx;
				flt_rule_entry.rule.hashable = prop->prop[cnt].is_rule_hashable;
				flt_rule_entry.rule.rule_id = prop->prop[cnt].rule_id;
				/* Rule ID of replicate is same as Q6 rule I.D */
				flt_index.rule_id_ex[idx_q6] = prop->prop[cnt].rule_id;


				if(!IPACM_Iface::ipacmcfg->is_dummy_VID(vlan_id))
				{
					value = vlan_id;
					flt_rule_entry.rule.eq_attrib.rule_eq_bitmap |= (1<<9);
					flt_rule_entry.rule.eq_attrib.metadata_meq32_present = 1;
					flt_rule_entry.rule.eq_attrib.metadata_meq32.offset = 0;
					flt_rule_entry.rule.eq_attrib.metadata_meq32.value = (value & 0xFFF)<<16;
					flt_rule_entry.rule.eq_attrib.metadata_meq32.mask = 0x0FFF0000;
				}
				else
				{
					/* For Dummy VID based ifaces add 1st Pass flt with source subnet range */
					mapping_info.vlan_id = vlan_id;
					if(IPACM_Iface::ipacmcfg->get_bridge_vlan_mapping(&mapping_info, true))
					{
						IPACM_LOG(IPACM_LOG_ERR, "Unable to find Bridge for Dummy VLAN ID %d\n", vlan_id);
						return IPACM_FAILURE;
					}

					/*Unset metadata eq bit and set mq32 eq bit*/
					flt_rule_entry.rule.eq_attrib.rule_eq_bitmap = flt_rule_entry.rule.eq_attrib.rule_eq_bitmap & ~(1<<9);
					flt_rule_entry.rule.eq_attrib.metadata_meq32_present = 0;
					flt_rule_entry.rule.eq_attrib.rule_eq_bitmap |= 0x20<<flt_rule_entry.rule.eq_attrib.num_offset_meq_32;
					flt_rule_entry.rule.eq_attrib.offset_meq_32[flt_rule_entry.rule.eq_attrib.num_offset_meq_32].offset = 12;
					flt_rule_entry.rule.eq_attrib.offset_meq_32[flt_rule_entry.rule.eq_attrib.num_offset_meq_32].value =
						mapping_info.bridge_ipv4 & mapping_info.subnet_mask;
					flt_rule_entry.rule.eq_attrib.offset_meq_32[flt_rule_entry.rule.eq_attrib.num_offset_meq_32].mask =
						mapping_info.subnet_mask;
					flt_rule_entry.rule.eq_attrib.num_offset_meq_32 ++;
				}

				/* start with prev = curr = 0
				 * find smallest q6 rule id greater than current xlat filter's rule id,
				 * commit set of rules formed till now excluding curr rule based on prev pointer
				 * make prev = curr i.e prev stores smallest rule id > max xlat rule id current consecutive set
				 */
				for (; curr < num_wan_ul_fl_rule_v4[j] && curr < MAX_NUM_EXT_PROPS; ++curr)
				{
					if (xlat_ctx.ul_rule_id_hdl_map[j][curr].rule_id > flt_rule_entry.rule.rule_id)
						break;
				}

				/* commit consecutive rules with single ioctl */
				if (curr != prev && pFilteringTable->num_rules != 0)
				{
					/* Starting Q6 rules after private subnet rules and rest maintains serial order
					 * private subnet rule -> 512(pdn2)->513(2)->514(1)->512(pdn1)->513(1)->514(1)->515->516...
					 */
					if (prev == 0) {
						/* Prefer anchoring after an already-installed eth/VLAN uplink default
						* rule so modem/XLAT UL rules never get evaluated ahead of it; fall
						* back to the subnet/MTU chain tail if no eth uplink rule exists yet. */
						pFilteringTable->add_after_hdl = 0;
						for (i = 0; i < IPA_MAX_NUM_OFFLOAD_VLANS; i++)
						{
							if (vlan_sta_info[i].v4_flt_hdl != 0)
								pFilteringTable->add_after_hdl = vlan_sta_info[i].v4_flt_hdl;
						}
						if (!pFilteringTable->add_after_hdl)
							pFilteringTable->add_after_hdl = private_fl_rule_hdl[j][num_wan_subnet_rules[j] - 1];
					}
					else
						pFilteringTable->add_after_hdl = xlat_ctx.ul_rule_id_hdl_map[j][prev - 1].flt_hdl;

					IPACM_LOG(IPACM_LOG_DEBUG, "Installing after 0x%x\n", pFilteringTable->add_after_hdl);

					if (!pFilteringTable->add_after_hdl)
					{
						for (int j = 0; j < MAX_NUM_IP_PASS_MPDN; j++)
						{
							if(IPACM_Iface::ipacmcfg->ip_pass_mpdn_table[j].valid_entry == true &&
									IPACM_Iface::ipacmcfg->ip_pass_mpdn_table[j].ip_pass_skip_nat == 1)
							{
								pFilteringTable->add_after_hdl = dft_v4fl_rule_hdl[0][IPV4_DEFAULT_FILTERTING_RULES - 1];
								IPACM_LOG(IPACM_LOG_DEBUG, "Add after handle 0x%x j %d\n", pFilteringTable->add_after_hdl, j);
								break;
							}
						}
					}
					else
						pFilteringTable->add_after_hdl = xlat_ctx.ul_rule_id_hdl_map[j][prev - 1].flt_hdl;

					IPACM_LOG(IPACM_LOG_DEBUG, "Installing after 0x%x\n", pFilteringTable->add_after_hdl);

					if (!pFilteringTable->add_after_hdl)
					{
						IPACM_LOG(IPACM_LOG_DEBUG, "Bad add_after_hdl = 0\n");
						ret = IPACM_FAILURE;
						goto fail;
					}

					if(false == m_filtering.AddFilteringRuleAfter(pFilteringTable))
					{
						IPACM_LOG(IPACM_LOG_ERR, "Error Adding RuleTable to Filtering, aborting...\n");
						ret = IPACM_FAILURE;
						goto fail;
					}
					else
					{
						for(i=0; i < pFilteringTable->num_rules; i++)
						{
							if (xlat_ctx.active_pdn_list[xlat_pdn_ctx_id].num_wan_mpdn_ul_xlat_fl_rule_v4[j] > MAX_WAN_UL_FILTER_RULES)
							{
								IPACM_LOG(IPACM_LOG_ERR, "Number of rules installed exceeded capacity\n");
								goto fail;
							}

							pos = xlat_ctx.active_pdn_list[xlat_pdn_ctx_id].num_wan_mpdn_ul_xlat_fl_rule_v4[j]++;
							xlat_ctx.active_pdn_list[xlat_pdn_ctx_id].wan_mpdn_ul_xlat_fl_rule_hdl_v4[j][pos] =
									pFilteringTable->rules[i].flt_rule_hdl;
							IPACM_LOG(IPACM_LOG_DEBUG, "flt rule id %d flt hdl %d\n",pFilteringTable->rules[i].rule.rule_id,
								xlat_ctx.active_pdn_list[xlat_pdn_ctx_id].wan_mpdn_ul_xlat_fl_rule_hdl_v4[j][pos]);
						}
						IPACM_Iface::ipacmcfg->increaseFltRuleCount(rx_prop->rx[idx].src_pipe, iptype, pFilteringTable->num_rules);
					}
					entry_idx = 0;
					pFilteringTable->num_rules = 0;
					prev = curr;
				}

				memcpy(&pFilteringTable->rules[entry_idx], &flt_rule_entry, sizeof(flt_rule_entry));
				pFilteringTable->num_rules++;
				IPACM_LOG(IPACM_LOG_DEBUG, "xlat meta-data is modified for rule: %d index %d metadata : 0x%x rule_id %d\n",
						cnt, entry_idx, flt_rule_entry.rule.eq_attrib.metadata_meq32.value, flt_index.rule_id_ex[idx_q6]);
				entry_idx++;
				idx_q6++;
			}
		}

		if (pFilteringTable->num_rules != 0)
		{
			if (prev == 0)
			{
				/* Prefer anchoring after an already-installed eth/VLAN uplink default
				* rule so modem/XLAT UL rules never get evaluated ahead of it; fall
				* back to the subnet/MTU chain tail if no eth uplink rule exists yet. */
				pFilteringTable->add_after_hdl = 0;
				for (i = 0; i < IPA_MAX_NUM_OFFLOAD_VLANS; i++)
				{
					if (vlan_sta_info[i].v4_flt_hdl != 0)
						pFilteringTable->add_after_hdl = vlan_sta_info[i].v4_flt_hdl;
				}
				if (!pFilteringTable->add_after_hdl)
					pFilteringTable->add_after_hdl = private_fl_rule_hdl[j][num_wan_subnet_rules[j] - 1];
			}
			else
				pFilteringTable->add_after_hdl = xlat_ctx.ul_rule_id_hdl_map[j][prev - 1].flt_hdl;

			IPACM_LOG(IPACM_LOG_DEBUG, "Installing after 0x%x\n", pFilteringTable->add_after_hdl);

			if (!pFilteringTable->add_after_hdl)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Bad add_after_hdl = 0\n");
				ret = IPACM_FAILURE;
				goto fail;
			}

			if(false == m_filtering.AddFilteringRuleAfter(pFilteringTable))
			{
				IPACM_LOG(IPACM_LOG_ERR, "Error Adding RuleTable to Filtering, aborting...\n");
				ret = IPACM_FAILURE;
				goto fail;
			}
			else
			{
				for(i=0; i < pFilteringTable->num_rules; i++)
				{
					if (xlat_ctx.active_pdn_list[xlat_pdn_ctx_id].num_wan_mpdn_ul_xlat_fl_rule_v4[j] > MAX_WAN_UL_FILTER_RULES)
					{
						IPACM_LOG(IPACM_LOG_INFO, "Number of rules installed exceeded capacity\n");
						goto fail;
					}
					pos = xlat_ctx.active_pdn_list[xlat_pdn_ctx_id].num_wan_mpdn_ul_xlat_fl_rule_v4[j]++;
					xlat_ctx.active_pdn_list[xlat_pdn_ctx_id].wan_mpdn_ul_xlat_fl_rule_hdl_v4[j][pos] =
						pFilteringTable->rules[i].flt_rule_hdl;
					IPACM_LOG(IPACM_LOG_DEBUG, "flt rule id %d flt hdl %d\n",pFilteringTable->rules[i].rule.rule_id,
						xlat_ctx.active_pdn_list[xlat_pdn_ctx_id].wan_mpdn_ul_xlat_fl_rule_hdl_v4[j][pos]);
				}
				IPACM_Iface::ipacmcfg->increaseFltRuleCount(rx_prop->rx[idx].src_pipe, iptype, pFilteringTable->num_rules);
			}
		}

		if(false == m_filtering.SendFilteringRuleIndex(&flt_index))
		{
			IPACM_LOG(IPACM_LOG_ERR, "Error sending filtering rule index, aborting...\n");
			ret = IPACM_FAILURE;
			goto fail;
		}
	
		if (pFilteringTable != NULL)
		{
			free(pFilteringTable);
			pFilteringTable = NULL;
		}
	}

fail:
	if (pFilteringTable != NULL)
		free(pFilteringTable);
	close(fd);
	return ret;
}

int IPACM_Lan::delete_mdpn_ul_xlat_filter_rule(int mux_id)
{
	int j, ret = IPACM_SUCCESS, xlat_pdn_ctx_id;

	xlat_pdn_ctx_id = get_pdn_xlat_ctx(mux_id, 0);
	if (xlat_pdn_ctx_id == IPACM_FAILURE)
	{
		IPACM_LOG(IPACM_LOG_ERR, "pdn not found in xlat ctx \n");
		return IPACM_FAILURE;
	}

	for (j = 0; j < rx_prop->num_rx_props / 2 && j < IPA_MAX_NUM_PROPS; j++)
	{
		if (xlat_ctx.active_pdn_list[xlat_pdn_ctx_id].num_wan_mpdn_ul_xlat_fl_rule_v4[j] == 0)
		{
			IPACM_LOG(IPACM_LOG_INFO, "No modem mpdn UL xlat rules were installed \n");
		}
		else
		{
			if(m_filtering.DeleteFilteringHdls(xlat_ctx.active_pdn_list[xlat_pdn_ctx_id].wan_mpdn_ul_xlat_fl_rule_hdl_v4[j],
				IPA_IP_v4, xlat_ctx.active_pdn_list[xlat_pdn_ctx_id].num_wan_mpdn_ul_xlat_fl_rule_v4[j]) == false)
			{
				IPACM_LOG(IPACM_LOG_ERR, "Error deleting mpdn uplink xlat filter rules, aborting...\n");
				ret = IPACM_FAILURE;
				goto fail;
			}
			IPACM_LOG(IPACM_LOG_INFO, "Deleted xlat mpdn rules for pdn mux : %d\n", mux_id);
			IPACM_Iface::ipacmcfg->decreaseFltRuleCount(rx_prop->rx[j].src_pipe, IPA_IP_v4,
					xlat_ctx.active_pdn_list[xlat_pdn_ctx_id].num_wan_mpdn_ul_xlat_fl_rule_v4[j]);
			memset(xlat_ctx.active_pdn_list[xlat_pdn_ctx_id].wan_mpdn_ul_xlat_fl_rule_hdl_v4[j],
					0, MAX_WAN_UL_FILTER_RULES*sizeof(uint32_t));
			xlat_ctx.active_pdn_list[xlat_pdn_ctx_id].num_wan_mpdn_ul_xlat_fl_rule_v4[j] = 0;
		}
	}

fail:
	return ret;
}

#endif

int IPACM_Lan::install_default_qos_rt_rules(uint8_t *client_mac, uint16_t client_vlan_id, enum ipa_ip_type iptype)
{
	struct ipa_ioc_add_rt_rule *rt_rule = NULL;
	struct ipa_rt_rule_add *rt_rule_entry;
	const int NUM_RULES = 1;
	int res = IPACM_SUCCESS;
	int idx = 0;
	enum ipa_client_type max_prio_pipe;
	uint32_t min_tc_bmap = 0xffffffff;
	int eth_index = 0;

	IPACM_LOG(IPACM_LOG_DEBUG, "set default qos tcp ack rule ip-type: %d \n", iptype);

	if (tx_prop == NULL)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "No rx properties registered for iface %s\n", dev_name);
		return IPACM_SUCCESS;
	}

	eth_index = get_eth_client_index(client_mac, client_vlan_id);
	if (eth_index == IPACM_INVALID_INDEX)
	{
		IPACM_LOG(IPACM_LOG_ERR, "eth client not found/attached \n");
		return IPACM_SUCCESS;
	}


	// delete previous rules . required because qos ack rules should go on top of client rules.
	if (iptype == IPA_IP_v4)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "Deleting dft qos v4 rt hdl 0x%x\n", dft_qos_rt_rule_hdl[0]);
		if (m_routing.DeleteRoutingHdl(dft_qos_rt_rule_hdl[0], IPA_IP_v4)
				== false)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Routing rule deletion failed!\n");
			res = IPACM_FAILURE;
			goto fail;
		}
		dft_qos_rt_rule_hdl[0] = 0;
	}
	IPACM_LOG(IPACM_LOG_DEBUG, "Finished delete default qos ipv4 rules \n");

	/* delete default v6 routing rule */
	if (iptype == IPA_IP_v6)
	{
		for (int i = 1; i < 3; i++)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Deleting dft qos v6 rt hdl 0x%x\n", dft_qos_rt_rule_hdl[i]);
			if (m_routing.DeleteRoutingHdl(dft_qos_rt_rule_hdl[i], IPA_IP_v6)
				== false) {
				IPACM_LOG(IPACM_LOG_ERR, "Routing rule deletion failed!\n");
				res = IPACM_FAILURE;
				goto fail;
			}
			dft_qos_rt_rule_hdl[i] = 0;
		}
	}
	IPACM_LOG(IPACM_LOG_DEBUG, "Finished delete default qos ipv6 rules \n");

	for (int j = 0; j < tx_prop->num_tx_props / 2 && j < IPA_MAX_NUM_PROPS; j++)
	{
		if (tx_prop->tx[2*j].tc_bmap &&
			(tx_prop->tx[2*j].tc_bmap < min_tc_bmap))
		{
			min_tc_bmap = tx_prop->tx[2 * j].tc_bmap;
			max_prio_pipe = tx_prop->tx[2 * j].dst_pipe;
		}
	}

	if (0xffffffff == min_tc_bmap)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "No qos pipes exist, skip %d \n", iptype);
		return res;
	}
	IPACM_LOG(IPACM_LOG_DEBUG, "Qos default rule to be installed on dst pipe %d with tc 0x%x \n", max_prio_pipe, min_tc_bmap);

	if (iptype == IPA_IP_v4)
	{
		rt_rule = (struct ipa_ioc_add_rt_rule *)
			 calloc(1, sizeof(struct ipa_ioc_add_rt_rule) +
							NUM_RULES * sizeof(struct ipa_rt_rule_add));

		if (!rt_rule)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Error Locate ipa_ioc_add_rt_rule memory...\n");
			return IPACM_FAILURE;
		}

		rt_rule->commit = 1;
		rt_rule->num_rules = NUM_RULES;
		rt_rule->ip = iptype;
		rt_rule_entry = &rt_rule->rules[0];
		rt_rule_entry->at_rear = false;
		rt_rule_entry->rule.dst = max_prio_pipe;  //go to A5
		rt_rule_entry->rule.attrib.attrib_mask = IPA_FLT_IS_PURE_ACK;
		strlcpy(rt_rule->rt_tbl_name, IPACM_Iface::ipacmcfg->rt_tbl_lan_v4.name, sizeof(rt_rule->rt_tbl_name));
		rt_rule_entry->rule.hdr_hdl = get_client_memptr(eth_client, eth_index)->hdr_hdl_v4;

		if (false == m_routing.AddRoutingRule(rt_rule))
		{
			IPACM_LOG(IPACM_LOG_ERR, "Routing rule addition failed!\n");
			res = IPACM_FAILURE;
			goto fail;
		}
		else if (rt_rule_entry->status)
		{
			IPACM_LOG(IPACM_LOG_ERR, "rt rule adding failed. Result=%d\n", rt_rule_entry->status);
			res = rt_rule_entry->status;
			goto fail;
		}
		dft_qos_rt_rule_hdl[0] = rt_rule_entry->rt_rule_hdl;
		IPACM_LOG(IPACM_LOG_DEBUG, "ipv4 iface qos default rt-rule hdl1=0x%x\n", dft_qos_rt_rule_hdl[0]);
	}
	else
	{
		rt_rule = (struct ipa_ioc_add_rt_rule *)
			calloc(1, sizeof(struct ipa_ioc_add_rt_rule) +
				   NUM_RULES * sizeof(struct ipa_rt_rule_add));

		if (!rt_rule)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Error Locate ipa_ioc_add_rt_rule memory...\n");
			return IPACM_FAILURE;
		}

		rt_rule->commit = 1;
		rt_rule->num_rules = NUM_RULES;
		rt_rule->ip = iptype;
		strlcpy(rt_rule->rt_tbl_name, IPACM_Iface::ipacmcfg->rt_tbl_v6.name, sizeof(rt_rule->rt_tbl_name));
		rt_rule_entry = &rt_rule->rules[0];
		rt_rule_entry->at_rear = false;
		rt_rule_entry->rule.dst = max_prio_pipe;  //go to A5
		rt_rule_entry->rule.attrib.attrib_mask = IPA_FLT_IS_PURE_ACK;
		rt_rule_entry->rule.hdr_hdl = 0;

		if (false == m_routing.AddRoutingRule(rt_rule))
		{
			IPACM_LOG(IPACM_LOG_ERR, "Routing rule addition failed!\n");
			res = IPACM_FAILURE;
			goto fail;
		} else if (rt_rule_entry->status)
		{
			IPACM_LOG(IPACM_LOG_ERR, "rt rule adding failed. Result=%d\n", rt_rule_entry->status);
			res = rt_rule_entry->status;
			goto fail;
		}
		dft_qos_rt_rule_hdl[1] = rt_rule_entry->rt_rule_hdl;

		/* setup same rule for v6_wan table*/
		strlcpy(rt_rule->rt_tbl_name, IPACM_Iface::ipacmcfg->rt_tbl_wan_v6.name, sizeof(rt_rule->rt_tbl_name));
		rt_rule_entry->rule.hdr_hdl = get_client_memptr(eth_client, eth_index)->hdr_hdl_v6;
		if (false == m_routing.AddRoutingRule(rt_rule))
		{
			IPACM_LOG(IPACM_LOG_ERR, "Routing rule addition failed!\n");
			res = IPACM_FAILURE;
			goto fail;
		} else if (rt_rule_entry->status)
		{
			IPACM_LOG(IPACM_LOG_ERR, "rt rule adding failed. Result=%d\n", rt_rule_entry->status);
			res = rt_rule_entry->status;
			goto fail;
		}
		dft_qos_rt_rule_hdl[2] = rt_rule_entry->rt_rule_hdl;

		IPACM_LOG(IPACM_LOG_DEBUG, "ipv6 wan iface rt-rule hdl=0x%x hdl=0x%x, \n",
				   dft_qos_rt_rule_hdl[1],
				   dft_qos_rt_rule_hdl[2]);

	}
	IPACM_LOG(IPACM_LOG_DEBUG, "finish route/filter rule ip-type: %d, res(%d)\n", iptype, res);

fail:
	if(rt_rule)
        {
		free(rt_rule);
		rt_rule = NULL;
        }
	return res;
}
