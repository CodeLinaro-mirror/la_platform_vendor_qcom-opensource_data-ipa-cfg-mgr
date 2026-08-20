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
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 */
/*!
	@file
	IPACM_Main.cpp

	@brief
	This file implements the IPAM functionality.

	@Author
	Skylar Chang

*/
/******************************************************************************

                      IPCM_MAIN.C

******************************************************************************/

#include <sys/socket.h>
#include <signal.h>
#include <fcntl.h>
#include <pthread.h>
#include <sys/ioctl.h>
#include <linux/if.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/limits.h>
#include <fcntl.h>
#include <sys/inotify.h>
#include <stdlib.h>
#include <execinfo.h>
#include "linux/ipa_qmi_service_v01.h"

#include "IPACM_CmdQueue.h"
#include "IPACM_EvtDispatcher.h"
#include "IPACM_Defs.h"
#include "IPACM_Neighbor.h"
#include "IPACM_IfaceManager.h"
#include "IPACM_Log.h"

#include "IPACM_ConntrackListener.h"
#include "IPACM_ConntrackClient.h"
#include "IPACM_Netlink.h"

/* not defined(FEATURE_IPA_ANDROID)*/
#ifndef FEATURE_IPA_ANDROID
#include "IPACM_LanToLan.h"
#endif
#if defined(FEATURE_SOCKSv5) && defined(FEATURE_IPV6_NAT)
#error SOCKSv5 and IPV6_NAT cannot work without run time modifications
#endif
#define IPA_DRIVER  "/dev/ipa"

#define IPACM_CFG_FILE_NAME    "IPACM_cfg.xml"
#define IPACM_CFG_EXT_FILE_NAME    "IPACM_cfg_ext.xml"
#ifdef FEATURE_RDKB
#define IPACM_CFG_EXT_FILE "/systemrw/data/ipa/IPACM_cfg_ext.xml"
#else
#define IPACM_CFG_EXT_FILE "/etc/data/ipa/IPACM_cfg_ext.xml"
#endif
#ifndef FEATURE_IPA_ANDROID
#define IPACM_PID_FILE "/var/run/data/ipa/ipacm.pid"
#ifdef FEATURE_RDKB
#define IPACM_DIR_NAME     "/systemrw/data/ipa"
#else
#define IPACM_DIR_NAME     "/etc/data/ipa"
#endif
#else
#define IPACM_PID_FILE "/data/misc/ipa/ipacm.pid"
#define IPACM_DIR_NAME     "/data/misc/ipa/"
#endif
#define IPACM_NAME "ipacm"

#define INOTIFY_EVENT_SIZE  (sizeof(struct inotify_event))
#define INOTIFY_BUF_LEN     (INOTIFY_EVENT_SIZE +  NAME_MAX + 1)

#define IPA_DRIVER_WLAN_EVENT_MAX_OF_ATTRIBS  3
#define IPA_DRIVER_WLAN_EVENT_SIZE  (sizeof(struct ipa_wlan_msg_ex)+ IPA_DRIVER_WLAN_EVENT_MAX_OF_ATTRIBS*sizeof(ipa_wlan_hdr_attrib_val))
#define IPA_DRIVER_PIPE_STATS_EVENT_SIZE  (sizeof(struct ipa_get_data_stats_resp_msg_v01))
#define IPA_DRIVER_WLAN_META_MSG    (sizeof(struct ipa_msg_meta))
#define IPA_DRIVER_WLAN_BUF_LEN     (sizeof(struct ipa_sw_flt_list_type))

#ifdef FEATURE_IPACM_RESTART
#define IPA_READY_QCMAP_NOTIFIER_FILE "/var/run/data/monitor/ipacmd.pid"
#endif

uint32_t ipacm_event_stats[IPACM_EVENT_MAX];

void ipa_is_ipacm_running(void);
int ipa_get_if_index(char *if_name, int *if_index);

#ifdef FEATURE_IPACM_RESTART
int ipa_reset();
int ipa_query_driver_event();
#endif
ipa_nl_sk_info_t sk_info;

/* start netlink query socket thread*/
void* netlink_events_query(void *param)
{
	IPACM_LOG(IPACM_LOG_DEBUG, "ipa_query_nl_getevents started\n");
	ipa_query_nl_getevents();
	return NULL;
}

/* start netlink socket monitor*/
void* netlink_start(void *param)
{
	ipa_nl_sk_fd_set_info_t sk_fdset;
	int ret_val = 0;
	memset(&sk_fdset, 0, sizeof(ipa_nl_sk_fd_set_info_t));
	IPACM_LOG(IPACM_LOG_DEBUG, "netlink starter memset sk_fdset succeeds\n");
	ret_val = ipa_nl_listener_init(NETLINK_ROUTE, (RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_ROUTE | RTMGRP_LINK |
																										RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR | RTMGRP_NEIGH |
																										RTNLGRP_IPV6_PREFIX),
																 &sk_fdset, ipa_nl_recv_msg, &sk_info);

	if (ret_val != IPACM_SUCCESS)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to initialize IPA netlink event listener\n");
		return NULL;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "Success to initialize IPA netlink event listener\n");
	return NULL;
}

/* start firewall-rule monitor*/
void* firewall_monitor(void *param)
{
	int length;
	int wd, wd1;
	char buffer[INOTIFY_BUF_LEN];
	int inotify_fd;
	ipacm_cmd_q_data evt_data;
	uint32_t mask = IN_MODIFY | IN_MOVE;

	inotify_fd = inotify_init();
	if (inotify_fd < 0)
	{
		perror("inotify_init");
		IPACM_LOG(IPACM_LOG_ERR, "inotify_init");
	}

	IPACM_LOG(IPACM_LOG_DEBUG,"Waiting for nofications in dirs %s with mask: 0x%x\n", IPACM_DIR_NAME,
		mask);

	wd = inotify_add_watch(inotify_fd,
												 IPACM_DIR_NAME,
												 mask);

	while (1)
	{
		length = read(inotify_fd, buffer, INOTIFY_BUF_LEN);
		if (length < 0)
		{
			IPACM_LOG(IPACM_LOG_ERR, "inotify read() error return length: %d and mask: 0x%x\n", length, mask);
			continue;
		}

		struct inotify_event* event;
		event = (struct inotify_event*)malloc(length);
		if(event == NULL)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate memory.\n");
			return NULL;
		}
		memset(event, 0, length);
		memcpy(event, buffer, length);

		if (event->len > 0)
		{
			if ( (event->mask & IN_MODIFY) || (event->mask & IN_MOVE))
			{
				if (event->mask & IN_ISDIR)
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "The directory %s was 0x%x\n", event->name, event->mask);
				}
				else if (!strncmp(event->name, IPACM_CFG_FILE_NAME, event->len)) // IPACM_configuration change
				{
					IPACM_LOG(IPACM_LOG_DEBUG,"File \"%s\" was 0x%x\n", event->name, event->mask);
					IPACM_LOG(IPACM_LOG_DEBUG,"The interested file %s .\n", IPACM_CFG_FILE_NAME);

					evt_data.event = IPA_CFG_CHANGE_EVENT;
					evt_data.evt_data = NULL;

					/* Insert IPA_FIREWALL_CHANGE_EVENT to command queue */
					IPACM_EvtDispatcher::PostEvt(&evt_data);
				}
				else if (!strncmp(event->name, IPACM_CFG_EXT_FILE_NAME, event->len)) // IPACM_configuration change
				{
					if (((IPACM_Iface::ipacmcfg->ipacm_emesh_enable == TRUE) && (IPACM_Iface::ipacmcfg->ipacm_emesh_mode >= 3)) ||
									((IPACM_Iface::ipacmcfg->device_mode == DEVMODE_STABRIDGE ) && IPACM_Iface::ipacmcfg->device_vlan_mode))
					{
						char IPACM_config_ext_file[IPA_MAX_FILE_LEN];
						IPACM_LOG(IPACM_LOG_DEBUG,"File \"%s\" was 0x%x\n", event->name, event->mask);
						IPACM_LOG(IPACM_LOG_DEBUG,"The interested file %s .\n", IPACM_CFG_EXT_FILE_NAME);

						strlcpy(IPACM_config_ext_file, IPACM_CFG_EXT_FILE, sizeof(IPACM_config_ext_file));
						if (IPACM_SUCCESS == IPACM_read_cfg_ext_xml(IPACM_config_ext_file,
							&IPACM_Iface::ipacmcfg->dscp_pcp_config))
						{
							IPACM_LOG(IPACM_LOG_DEBUG, "Config EXT (DSCP-PCP) XML read OK \n");

							if((memcmp(&(IPACM_Iface::ipacmcfg->dscp_pcp_config), &(IPACM_Iface::ipacmcfg->dscp_pcp_config_cache),
								sizeof(IPACM_Iface::ipacmcfg->dscp_pcp_config)) == 0))
							{
								IPACM_LOG(IPACM_LOG_DEBUG, "Ignore Config file change as there is no change in the config\n");
							}
							else
							{
								IPACM_Iface::ipacmcfg->update_dscp_pcp_mapping_table();
								evt_data.event = IPA_DSCP_PCP_CONFIG_CHANGE_EVENT;
								evt_data.evt_data = NULL;

								/* Insert IPA_DSCP_PCP_CONFIG_CHANGE_EVENT to command queue */
								IPACM_EvtDispatcher::PostEvt(&evt_data);
							}
						}
						else
						{
							IPACM_LOG(IPACM_LOG_ERR, "Config EXT (DSCP-PCP) XML read failed and not updating uc \n");
						}
					}
					else
					{
						IPACM_LOG(IPACM_LOG_ERR, "Easy Mesh is not supported or has lower mode \n");
					}
				}
			}
			IPACM_LOG(IPACM_LOG_DEBUG, "Received monitoring event %s.\n", event->name);
		}
		free(event);
	}

	(void)inotify_rm_watch(inotify_fd, wd);
	(void)inotify_rm_watch(inotify_fd, wd1);
	(void)close(inotify_fd);
	return NULL;
}


/* start IPACM wan-driver notifier */
void* ipa_driver_msg_notifier(void *param)
{
	int length, fd, cnt;

#ifdef FEATURE_IPACM_RESTART
	FILE *fp = NULL;
#endif
	char buffer[IPA_DRIVER_WLAN_META_MSG + IPA_DRIVER_WLAN_BUF_LEN];
	struct ipa_msg_meta event_hdr;
	struct ipa_ecm_msg event_ecm;
	struct ipa_wan_msg event_wan;
	struct ipa_wlan_msg_ex event_ex_o;
	struct ipa_wlan_msg *event_wlan=NULL;
	struct ipa_wlan_msg_ex *event_ex= NULL;
	struct ipa_get_data_stats_resp_msg_v01 event_data_stats;
	struct ipa_get_apn_data_stats_resp_msg_v01 event_network_stats;
#ifdef FEATURE_IPACM_PER_CLIENT_STATS
	struct ipa_lan_client_msg event_lan_client;
#endif

	ipacm_cmd_q_data evt_data;
	ipacm_event_data_mac *data = NULL;
	ipacm_event_data_fid *data_fid = NULL;
	ipacm_event_data_fid *data_fid2 = NULL;
	ipacm_event_data_iptype *data_iptype = NULL;
	ipacm_event_data_wlan_ex *data_ex;
	ipa_get_data_stats_resp_msg_v01 *data_tethering_stats = NULL;
	ipa_get_apn_data_stats_resp_msg_v01 *data_network_stats = NULL;
	ipacm_event_connection *data_event_conn = NULL;
	ipacm_event_ip_pass_pdn_info *ip_pass_pdn_data;
	ipacm_event_ip_collision_pdn_info *ip_collision_pdn_data;

#if defined(FEATURE_L2TP) || defined(FEATURE_VLAN_MPDN)
	ipa_vlan_iface_info vlan_info;
	ipa_ioc_l2tp_vlan_mapping_info mapping;
#endif
	ipacm_cmd_q_data new_neigh_evt;
	ipacm_event_data_all* new_neigh_data;
	ipa_ioc_gsb_info *event_gsb = NULL;
	ipa_ioc_pdn_config *pdn_info = NULL;
#ifdef FEATURE_STATIC_POLICY
	ipa_ioc_pdn_dscp_map_info *pdn_dscp_info = NULL;
#endif
#ifdef FEATURE_PPPOE
	ipa_ioc_pppoe_info *pppoe_info = NULL;
#endif
#ifdef IPA_IOC_SET_MAC_FLT
	ipa_ioc_mac_client_list_type *event_mac_flt = NULL;
#endif

#ifdef IPA_IOC_SET_SW_FLT
	ipa_sw_flt_list_type *sw_flt = NULL;
#endif

#ifdef FEATURE_SOCKSv5
	ipa_socksv5_msg add_socksv5_info;
	uint32_t del_socksv5_info;
#endif
#ifdef IPA_IOCTL_SET_PKT_THRESHOLD
	ipa_set_pkt_threshold *pkt_th = NULL, *pkt_th_info = NULL;
#endif
#ifdef IPA_IOC_SET_IPPT_SW_FLT
	ipa_ippt_sw_flt_list_type *ippt_sw_flt_list = NULL, *ippt_sw_flt_list_info = NULL;
#endif
	struct ipa_move_nat_req_msg_v01 *move_nat;
	ipacm_event_move_nat *move_nat_data;
	struct ipa_macsec_map *macsec_map = NULL;
	char* pdn_name = NULL;
	int CurrentIfaceIndex;
#ifdef FEATURE_IPA_IPSEC
	struct ipa_ioc_ipsec_ul_flt_attr *ipsec_ul_flt;
#endif
	struct ipa_ioc_qos_config *qos_param;
	struct ipa_macsec_map *macsecMap = NULL;
	char iface_name[IPA_RESOURCE_NAME_MAX];

	fd = open(IPA_DRIVER, O_RDWR);
	if (fd < 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed opening %s.\n", IPA_DRIVER);
		return NULL;
	}

	while (1)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "Waiting for notifications from IPA driver \n");
		memset(buffer, 0, sizeof(buffer));
		memset(&evt_data, 0, sizeof(evt_data));
		memset(&new_neigh_evt, 0, sizeof(ipacm_cmd_q_data));
		new_neigh_data = NULL;
		data = NULL;
		data_fid = NULL;
		data_tethering_stats = NULL;
		data_network_stats = NULL;

		length = read(fd, buffer, IPA_DRIVER_WLAN_META_MSG + IPA_DRIVER_WLAN_BUF_LEN);
		if (length < 0)
		{
			perror("didn't read IPA_driver correctly");
			IPACM_LOG(IPACM_LOG_ERR, "didn't read IPA_driver correctly");
			continue;
		}

		memcpy(&event_hdr, buffer,sizeof(struct ipa_msg_meta));
		IPACM_LOG(IPACM_LOG_DEBUG, "Message type: %d\n", event_hdr.msg_type);
		IPACM_LOG(IPACM_LOG_DEBUG, "Event header length received: %d\n",event_hdr.msg_len);

		/* Insert WLAN_DRIVER_EVENT to command queue */
		switch (event_hdr.msg_type)
		{

		case SW_ROUTING_ENABLE:
			IPACM_LOG(IPACM_LOG_INFO, "Received SW_ROUTING_ENABLE\n");
			evt_data.event = IPA_SW_ROUTING_ENABLE;
			IPACM_LOG(IPACM_LOG_DEBUG, "Not supported anymore\n");
			continue;

		case SW_ROUTING_DISABLE:
			IPACM_LOG(IPACM_LOG_INFO, "Received SW_ROUTING_DISABLE\n");
			evt_data.event = IPA_SW_ROUTING_DISABLE;
			IPACM_LOG(IPACM_LOG_DEBUG, "Not supported anymore\n");
			continue;

		case WLAN_AP_CONNECT:
			event_wlan = (struct ipa_wlan_msg *) (buffer + sizeof(struct ipa_msg_meta));
			IPACM_LOG(IPACM_LOG_INFO, "Received WLAN_AP_CONNECT name: %s\n",event_wlan->name);
			IPACM_LOG(IPACM_LOG_INFO, "AP Mac Address %02x:%02x:%02x:%02x:%02x:%02x\n",
							 event_wlan->mac_addr[0], event_wlan->mac_addr[1], event_wlan->mac_addr[2],
							 event_wlan->mac_addr[3], event_wlan->mac_addr[4], event_wlan->mac_addr[5]);
                        data_fid = (ipacm_event_data_fid *)malloc(sizeof(ipacm_event_data_fid));
			if(data_fid == NULL)
			{
				IPACM_LOG(IPACM_LOG_ERR, "unable to allocate memory for event_wlan data_fid\n");
				return NULL;
			}
			memset(data_fid,0,sizeof(ipacm_event_data_fid));
			if(IPACM_FAILURE == ipa_get_if_index(event_wlan->name, &(data_fid->if_index))){
				data_fid->if_index = event_wlan->if_index;
				IPACM_LOG(IPACM_LOG_DEBUG, "Using WLAN_AP_CONNECT if_index: %d\n",event_wlan->if_index);
			}
			if(event_wlan->mld_enabled && strstr(event_wlan->name,"mld"))
			{
				snprintf(data_fid->iface_name, sizeof(data_fid->iface_name),
							"%s_%d_%d", event_wlan->name,event_wlan->instance_id,
							event_wlan->vdev_id);
			}
			else
			{
				strlcpy(data_fid->iface_name, event_wlan->name, sizeof(data_fid->iface_name));
			}
			data_fid->mlo_enabled = event_wlan->mld_enabled;
			IPACM_LOG(IPACM_LOG_DEBUG, "AP MLO enabled %d",event_wlan->mld_enabled);
			IPACM_LOG(IPACM_LOG_DEBUG, "Posting event with %s\n", data_fid->iface_name);
			evt_data.event = IPA_WLAN_AP_LINK_UP_EVENT;
#ifdef IPA_WDI_AST_UPDATE
			data_fid->ast_update = event_wlan->ast_update;
#endif
			evt_data.evt_data = data_fid;
			break;

		case WLAN_AP_DISCONNECT:
			event_wlan = (struct ipa_wlan_msg *)(buffer + sizeof(struct ipa_msg_meta));
			IPACM_LOG(IPACM_LOG_INFO, "Received WLAN_AP_DISCONNECT name: %s\n",event_wlan->name);
			IPACM_LOG(IPACM_LOG_INFO, "AP Mac Address %02x:%02x:%02x:%02x:%02x:%02x\n",
							 event_wlan->mac_addr[0], event_wlan->mac_addr[1], event_wlan->mac_addr[2],
							 event_wlan->mac_addr[3], event_wlan->mac_addr[4], event_wlan->mac_addr[5]);
                        data_fid = (ipacm_event_data_fid *)malloc(sizeof(ipacm_event_data_fid));
			if(data_fid == NULL)
			{
				IPACM_LOG(IPACM_LOG_ERR, "unable to allocate memory for event_wlan data_fid\n");
				return NULL;
			}
			memset(data_fid,0,sizeof(ipacm_event_data_fid));
			if(IPACM_FAILURE == ipa_get_if_index(event_wlan->name, &(data_fid->if_index)))
			{
				data_fid->if_index = event_wlan->if_index;
				IPACM_LOG(IPACM_LOG_DEBUG, "Using WLAN_AP_DISCONNECT if_index: %d\n",event_wlan->if_index);
			}
			if(event_wlan->mld_enabled && strstr(event_wlan->name,"mld"))
			{
				snprintf(data_fid->iface_name, sizeof(data_fid->iface_name),
							"%s_%d_%d", event_wlan->name,event_wlan->instance_id, event_wlan->vdev_id);
			}
			else
			{
				strlcpy(data_fid->iface_name, event_wlan->name, sizeof(data_fid->iface_name));
			}
			IPACM_LOG(IPACM_LOG_DEBUG, "Posting event with %s\n", data_fid->iface_name);
			evt_data.event = IPA_WLAN_LINK_DOWN_EVENT;
			evt_data.evt_data = data_fid;
			break;
		case WLAN_STA_CONNECT:
			event_wlan = (struct ipa_wlan_msg *)(buffer + sizeof(struct ipa_msg_meta));
			IPACM_LOG(IPACM_LOG_INFO, "Received WLAN_STA_CONNECT name: %s\n",event_wlan->name);
			IPACM_LOG(IPACM_LOG_INFO, "STA Mac Address %02x:%02x:%02x:%02x:%02x:%02x\n",
							 event_wlan->mac_addr[0], event_wlan->mac_addr[1], event_wlan->mac_addr[2],
							 event_wlan->mac_addr[3], event_wlan->mac_addr[4], event_wlan->mac_addr[5]);
			data = (ipacm_event_data_mac *)malloc(sizeof(ipacm_event_data_mac));
			if(data == NULL)
			{
				IPACM_LOG(IPACM_LOG_ERR, "unable to allocate memory for event_wlan data_fid\n");
				return NULL;
			}
			memcpy(data->mac_addr,
				 event_wlan->mac_addr,
				 sizeof(event_wlan->mac_addr));
			ipa_get_if_index(event_wlan->name, &(data->if_index));
			evt_data.event = IPA_WLAN_STA_LINK_UP_EVENT;
			evt_data.evt_data = data;
			break;

		case WLAN_STA_DISCONNECT:
			event_wlan = (struct ipa_wlan_msg *)(buffer + sizeof(struct ipa_msg_meta));
			IPACM_LOG(IPACM_LOG_INFO, "Received WLAN_STA_DISCONNECT name: %s\n",event_wlan->name);
			IPACM_LOG(IPACM_LOG_INFO, "STA Mac Address %02x:%02x:%02x:%02x:%02x:%02x\n",
							 event_wlan->mac_addr[0], event_wlan->mac_addr[1], event_wlan->mac_addr[2],
							 event_wlan->mac_addr[3], event_wlan->mac_addr[4], event_wlan->mac_addr[5]);
                        data_fid = (ipacm_event_data_fid *)malloc(sizeof(ipacm_event_data_fid));
			if(data_fid == NULL)
			{
				IPACM_LOG(IPACM_LOG_ERR,"unable to allocate memory for event_wlan data_fid\n");
				goto done;
			}
			if(IPACM_FAILURE == ipa_get_if_index(event_wlan->name, &(data_fid->if_index)))
			{
				data_fid->if_index = event_wlan->if_index;
				IPACM_LOG(IPACM_LOG_DEBUG, "Using WLAN_STA_DISCONNECT if_index: %d\n",event_wlan->if_index);
			}
			evt_data.event = IPA_WLAN_LINK_DOWN_EVENT;
			evt_data.evt_data = data_fid;
			break;

		case WLAN_CLIENT_CONNECT:
			event_wlan = (struct ipa_wlan_msg *)(buffer + sizeof(struct ipa_msg_meta));
			IPACM_LOG(IPACM_LOG_INFO, "WLAN_CLIENT_CONNECT: Mac Address %02x:%02x:%02x:%02x:%02x:%02x\n",
							 event_wlan->mac_addr[0], event_wlan->mac_addr[1], event_wlan->mac_addr[2],
							 event_wlan->mac_addr[3], event_wlan->mac_addr[4], event_wlan->mac_addr[5]);
		        data = (ipacm_event_data_mac *)malloc(sizeof(ipacm_event_data_mac));
		        if (data == NULL)
		        {
		    	        IPACM_LOG(IPACM_LOG_INFO,"unable to allocate memory for event_wlan data\n");
		    	        goto done;
		        }
			memcpy(data->mac_addr,
						 event_wlan->mac_addr,
						 sizeof(event_wlan->mac_addr));
			ipa_get_if_index(event_wlan->name, &(data->if_index));
		        evt_data.event = IPA_WLAN_CLIENT_ADD_EVENT;
			evt_data.evt_data = data;
			break;

		case WLAN_CLIENT_CONNECT_EX:
			IPACM_LOG(IPACM_LOG_INFO, "Received WLAN_CLIENT_CONNECT_EX\n");

			memcpy(&event_ex_o, buffer + sizeof(struct ipa_msg_meta),sizeof(struct ipa_wlan_msg_ex));
			if(event_ex_o.num_of_attribs > IPA_DRIVER_WLAN_EVENT_MAX_OF_ATTRIBS)
			{
				IPACM_LOG(IPACM_LOG_INFO,"buffer size overflow\n");
				goto done;
			}
			length = sizeof(ipa_wlan_msg_ex)+ event_ex_o.num_of_attribs * sizeof(ipa_wlan_hdr_attrib_val);
			IPACM_LOG(IPACM_LOG_DEBUG, "num_of_attribs %d, length %d\n", event_ex_o.num_of_attribs, length);
			event_ex = (ipa_wlan_msg_ex *)malloc(length);
			if(event_ex == NULL )
			{
				IPACM_LOG(IPACM_LOG_ERR,"Unable to allocate memory\n");
				goto done;
			}
			memcpy(event_ex, buffer + sizeof(struct ipa_msg_meta), length);
			data_ex = (ipacm_event_data_wlan_ex *)malloc(sizeof(ipacm_event_data_wlan_ex) + event_ex_o.num_of_attribs * sizeof(ipa_wlan_hdr_attrib_val));
			if (data_ex == NULL)
			{
				IPACM_LOG(IPACM_LOG_ERR,"unable to allocate memory for event data\n");
		    	goto done;
		    }

			/* Construct new_neighbor msg with netdev device internally */
			new_neigh_data = (ipacm_event_data_all*)malloc(sizeof(ipacm_event_data_all));
			if(new_neigh_data == NULL)
			{
				IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate memory.\n");
				goto done;
			}

			memset(new_neigh_data, 0, sizeof(ipacm_event_data_all));
			data_ex->num_of_attribs = event_ex->num_of_attribs;

			memcpy(data_ex->attribs,
						event_ex->attribs,
						event_ex->num_of_attribs * sizeof(ipa_wlan_hdr_attrib_val));

			if(IPACM_FAILURE == ipa_get_if_index(event_ex->name, &(data_ex->if_index)))
			{
				/* Condition for hmt mlo */
				strlcpy(iface_name,event_ex->name,sizeof(iface_name));
				char* char_idx =  strstr(iface_name, "_");
				if (char_idx) {
					char_idx[0] = '\0';
					IPACM_LOG(IPACM_LOG_DEBUG, "truncated iface name %s\n", iface_name);
				}
				ipa_get_if_index(iface_name, &(data_ex->if_index));
			}
			if(strstr(event_ex->name, "mld"))
			{
				snprintf(data_ex->iface_name, sizeof(event_ex->name),
					"%s_%d_%d", event_ex->name,event_ex->instance_id, event_ex->vdev_id);
			}
			else
			{
				strlcpy(data_ex->iface_name, event_ex->name, sizeof(data_ex->iface_name));
			}

			IPACM_LOG(IPACM_LOG_DEBUG, "Received interface index %d for interface name %s\n",data_ex->if_index, data_ex->iface_name);
			evt_data.event = IPA_WLAN_CLIENT_ADD_EVENT_EX;
			evt_data.evt_data = data_ex;

			strlcpy(new_neigh_data->iface_name, data_ex->iface_name, IPA_IFACE_NAME_LEN);
			new_neigh_data->iptype = IPA_IP_v6;
			for(cnt = 0; cnt < event_ex->num_of_attribs; cnt++)
			{
				if(event_ex->attribs[cnt].attrib_type == WLAN_HDR_ATTRIB_MAC_ADDR)
				{
					memcpy(new_neigh_data->mac_addr, event_ex->attribs[cnt].u.mac_addr, sizeof(new_neigh_data->mac_addr));
					IPACM_LOG(IPACM_LOG_DEBUG, "Mac Address %02x:%02x:%02x:%02x:%02x:%02x\n",
								 event_ex->attribs[cnt].u.mac_addr[0], event_ex->attribs[cnt].u.mac_addr[1], event_ex->attribs[cnt].u.mac_addr[2],
								 event_ex->attribs[cnt].u.mac_addr[3], event_ex->attribs[cnt].u.mac_addr[4], event_ex->attribs[cnt].u.mac_addr[5]);
				}
				else if(event_ex->attribs[cnt].attrib_type == WLAN_HDR_ATTRIB_STA_ID)
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "Wlan client id %d\n",event_ex->attribs[cnt].u.sta_id);
				}
	#ifdef WLAN_HDR_ATTRIB_TA_PEER_ID
				else if(event_ex->attribs[cnt].attrib_type == WLAN_HDR_ATTRIB_TA_PEER_ID)
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "Wlan ta peer id %d\n",event_ex->attribs[cnt].u.ta_peer_id);
				}
	#endif
				else
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "Wlan message has unexpected type!\n");
				}
			}
			new_neigh_data->if_index = data_ex->if_index;
			new_neigh_evt.evt_data = (void*)new_neigh_data;
			new_neigh_evt.event = IPA_NEW_NEIGH_EVENT;

			free(event_ex);
			break;

		case WLAN_CLIENT_DISCONNECT:
			IPACM_LOG(IPACM_LOG_DEBUG, "Received WLAN_CLIENT_DISCONNECT\n");
			event_wlan = (struct ipa_wlan_msg *)(buffer + sizeof(struct ipa_msg_meta));
			IPACM_LOG(IPACM_LOG_INFO,"Mac Address %02x:%02x:%02x:%02x:%02x:%02x\n",
							 event_wlan->mac_addr[0], event_wlan->mac_addr[1], event_wlan->mac_addr[2],
							 event_wlan->mac_addr[3], event_wlan->mac_addr[4], event_wlan->mac_addr[5]);
			data = (ipacm_event_data_mac *)malloc(sizeof(ipacm_event_data_mac));
			if (data == NULL)
			{
				IPACM_LOG(IPACM_LOG_ERR,"unable to allocate memory for event_wlan data\n");
				goto done;
			}
			if(IPACM_FAILURE == ipa_get_if_index(event_wlan->name, &(data->if_index)))
			{
				data->if_index = event_wlan->if_index;
				IPACM_LOG(IPACM_LOG_DEBUG, "Using WLAN_CLIENT_DISCONNECT if_index: %d\n",event_wlan->if_index);
			}
			new_neigh_data = (ipacm_event_data_all*)malloc(sizeof(ipacm_event_data_all));
			if(new_neigh_data == NULL)
			{
				IPACM_LOG(IPACM_LOG_ERR,"Failed to allocate memory.\n");
				goto done;
			}
			memset(new_neigh_data, 0, sizeof(ipacm_event_data_all));

			if(strstr(event_wlan->name, "mld"))
			{
				snprintf(data->iface_name, sizeof(data->iface_name),
					"%s_%d_%d", event_wlan->name,event_wlan->instance_id, event_wlan->vdev_id);
			}
			else
			{
				strlcpy(data->iface_name, event_wlan->name, sizeof(data->iface_name));
			}
			strlcpy(new_neigh_data->iface_name, data->iface_name, IPA_IFACE_NAME_LEN);
			new_neigh_data->iptype = IPA_IP_v6;
			memcpy(new_neigh_data->mac_addr, event_wlan->mac_addr, sizeof(new_neigh_data->mac_addr));
			new_neigh_data->if_index = data->if_index;
			new_neigh_evt.evt_data = (void*)new_neigh_data;
			new_neigh_evt.event = IPA_DEL_NEIGH_EVENT;

			IPACM_LOG(IPACM_LOG_DEBUG, "Posting with %s\n", data->iface_name);
			memcpy(data->mac_addr,
						 event_wlan->mac_addr,
						 sizeof(event_wlan->mac_addr));
			evt_data.event = IPA_WLAN_CLIENT_DEL_EVENT;
			evt_data.evt_data = data;
			break;

		case WLAN_CLIENT_POWER_SAVE_MODE:
			IPACM_LOG(IPACM_LOG_INFO, "Received WLAN_CLIENT_POWER_SAVE_MODE\n");
			event_wlan = (struct ipa_wlan_msg *)(buffer + sizeof(struct ipa_msg_meta));
			IPACM_LOG(IPACM_LOG_INFO, "Mac Address %02x:%02x:%02x:%02x:%02x:%02x\n",
							 event_wlan->mac_addr[0], event_wlan->mac_addr[1], event_wlan->mac_addr[2],
							 event_wlan->mac_addr[3], event_wlan->mac_addr[4], event_wlan->mac_addr[5]);
		        data = (ipacm_event_data_mac *)malloc(sizeof(ipacm_event_data_mac));
		        if (data == NULL)
		        {
		    	        IPACM_LOG(IPACM_LOG_ERR, "unable to allocate memory for event_wlan data\n");
		    	        return NULL;
		        }
			memcpy(data->mac_addr,
						 event_wlan->mac_addr,
						 sizeof(event_wlan->mac_addr));
			ipa_get_if_index(event_wlan->name, &(data->if_index));
			evt_data.event = IPA_WLAN_CLIENT_POWER_SAVE_EVENT;
			evt_data.evt_data = data;
			break;

		case WLAN_CLIENT_NORMAL_MODE:
			IPACM_LOG(IPACM_LOG_INFO, "Received WLAN_CLIENT_NORMAL_MODE\n");
			event_wlan = (struct ipa_wlan_msg *)(buffer + sizeof(struct ipa_msg_meta));
			IPACM_LOG(IPACM_LOG_INFO, "Mac Address %02x:%02x:%02x:%02x:%02x:%02x\n",
							 event_wlan->mac_addr[0], event_wlan->mac_addr[1], event_wlan->mac_addr[2],
							 event_wlan->mac_addr[3], event_wlan->mac_addr[4], event_wlan->mac_addr[5]);
		        data = (ipacm_event_data_mac *)malloc(sizeof(ipacm_event_data_mac));
		        if (data == NULL)
		        {
		    	       IPACM_LOG(IPACM_LOG_ERR,"unable to allocate memory for event_wlan data\n");
		    	       goto done;
		        }
			memcpy(data->mac_addr,
						 event_wlan->mac_addr,
						 sizeof(event_wlan->mac_addr));
			ipa_get_if_index(event_wlan->name, &(data->if_index));
			evt_data.evt_data = data;
			evt_data.event = IPA_WLAN_CLIENT_RECOVER_EVENT;
			break;

		case ECM_CONNECT:
			memcpy(&event_ecm, buffer + sizeof(struct ipa_msg_meta), sizeof(struct ipa_ecm_msg));
			IPACM_LOG(IPACM_LOG_INFO,"Received ECM_CONNECT name: %s, ifindex: %d\n", event_ecm.name, event_ecm.ifindex);
			data_fid = (ipacm_event_data_fid *)malloc(sizeof(ipacm_event_data_fid));
			if(data_fid == NULL)
			{
				IPACM_LOG(IPACM_LOG_ERR,"unable to allocate memory for event_ecm data_fid\n");
				goto done;
			}
			if (IPACM_Iface::ipa_get_if_index(event_ecm.name, &CurrentIfaceIndex) == IPACM_SUCCESS)
			{
				IPACM_LOG(IPACM_LOG_INFO,"Notifing ifindex: %d\n", CurrentIfaceIndex);
				data_fid->if_index = CurrentIfaceIndex;
			}
			else
			{
				data_fid->if_index = event_ecm.ifindex;
			}
			evt_data.event = IPA_USB_LINK_UP_EVENT;
			evt_data.evt_data = data_fid;
			ipa_nl_send_getroute(IPA_IP_v4);
			ipa_nl_send_getroute(IPA_IP_v6);
			break;

		case ECM_DISCONNECT:
			memcpy(&event_ecm, buffer + sizeof(struct ipa_msg_meta), sizeof(struct ipa_ecm_msg));
			IPACM_LOG(IPACM_LOG_INFO, "Received ECM_DISCONNECT name: %s\n",event_ecm.name);

			for(int i=0; i < MAX_NUM_PPPOE_MPDN; i++)
			{
				if(IPACM_Iface::ipacmcfg->eth_wan_iface_table_idx[i] >= 0 &&
					strncmp(
						IPACM_Iface::ipacmcfg->iface_table[IPACM_Iface::ipacmcfg->eth_wan_iface_table_idx[i]].phy_dev_name,
						event_ecm.name, sizeof(event_ecm.name)) == 0)
				{
					data_fid2 = (ipacm_event_data_fid *)malloc(sizeof(ipacm_event_data_fid));
					if(data_fid2 == NULL)
					{
						IPACM_LOG(IPACM_LOG_ERR, "unable to allocate memory for event_ecm data_fid\n");
						return NULL;
					}
					data_fid2->if_index =
						IPACM_Iface::ipacmcfg->iface_table[IPACM_Iface::ipacmcfg->eth_wan_iface_table_idx[i]].netlink_interface_index;
					evt_data.event = IPA_LINK_DOWN_EVENT;
					evt_data.evt_data = data_fid2;
					IPACM_LOG(IPACM_LOG_DEBUG, "Posting IPA_LINK_DOWN_EVENT event %d for ETH VLAN iface:%d dev_name:%s\n",
						evt_data.event, data_fid2->if_index,
						IPACM_Iface::ipacmcfg->iface_table[IPACM_Iface::ipacmcfg->eth_wan_iface_table_idx[i]].iface_name);
					IPACM_EvtDispatcher::PostEvt(&evt_data);
				}
			}

			memset(&evt_data, 0, sizeof(evt_data));
			data_fid = (ipacm_event_data_fid *)malloc(sizeof(ipacm_event_data_fid));
			if(data_fid == NULL)
			{
				IPACM_LOG(IPACM_LOG_ERR,"unable to allocate memory for event_ecm data_fid\n");
				goto done;
			}
			if (IPACM_Iface::ipa_get_if_index(event_ecm.name, &CurrentIfaceIndex) == IPACM_SUCCESS)
			{
				IPACM_LOG(IPACM_LOG_DEBUG,"Notifing ifindex: %d\n", CurrentIfaceIndex);
				data_fid->if_index = CurrentIfaceIndex;
			}
			else
			{
				data_fid->if_index = event_ecm.ifindex;
			}
			evt_data.event = IPA_LINK_DOWN_EVENT;
			evt_data.evt_data = data_fid;
			break;

#ifdef FEATURE_IPACM_RESTART
		case IPA_DONE_RESTORE_EVENT:
			IPACM_LOG(IPACM_LOG_INFO, "Received IPA_DONE_RESTORE_EVENT\n");
			fp = fopen(IPA_READY_QCMAP_NOTIFIER_FILE, "w");
			if (fp == NULL)
			{
				IPACM_LOG(IPACM_LOG_ERR, "can't open IPA ready monitor file\n");
				break;
			}
			if (fputs("IPA event restore done", fp) < 0)
			{
				IPACM_LOG(IPACM_LOG_ERR, "Failed to write to IPA ready monitor file\n");
			}
			fclose(fp);
			break;
#endif
		/* Add for 8994 Android case */
		case WAN_UPSTREAM_ROUTE_ADD:
			memcpy(&event_wan, buffer + sizeof(struct ipa_msg_meta), sizeof(struct ipa_wan_msg));
			IPACM_LOG(IPACM_LOG_INFO,"Received WAN_UPSTREAM_ROUTE_ADD name: %s, tethered name: %s\n", event_wan.upstream_ifname, event_wan.tethered_ifname);
			data_iptype = (ipacm_event_data_iptype *)malloc(sizeof(ipacm_event_data_iptype));
			if(data_iptype == NULL)
			{
				IPACM_LOG(IPACM_LOG_ERR,"unable to allocate memory for event_ecm data_iptype\n");
				goto done;
			}
			ipa_get_if_index(event_wan.upstream_ifname, &(data_iptype->if_index));
			ipa_get_if_index(event_wan.tethered_ifname, &(data_iptype->if_index_tether));
			data_iptype->iptype = event_wan.ip;
			IPACM_LOG(IPACM_LOG_DEBUG, "Received WAN_UPSTREAM_ROUTE_ADD: fid(%d) tether_fid(%d) ip-type(%d)\n", data_iptype->if_index,
					data_iptype->if_index_tether, data_iptype->iptype);
			evt_data.event = IPA_WAN_UPSTREAM_ROUTE_ADD_EVENT;
			evt_data.evt_data = data_iptype;
			break;
		case WAN_UPSTREAM_ROUTE_DEL:
			memcpy(&event_wan, buffer + sizeof(struct ipa_msg_meta), sizeof(struct ipa_wan_msg));
			IPACM_LOG(IPACM_LOG_INFO,"Received WAN_UPSTREAM_ROUTE_DEL name: %s, tethered name: %s\n", event_wan.upstream_ifname, event_wan.tethered_ifname);
			data_iptype = (ipacm_event_data_iptype *)malloc(sizeof(ipacm_event_data_iptype));
			if(data_iptype == NULL)
			{
				IPACM_LOG(IPACM_LOG_ERR,"unable to allocate memory for event_ecm data_iptype\n");
				goto done;
			}
			ipa_get_if_index(event_wan.upstream_ifname, &(data_iptype->if_index));
			ipa_get_if_index(event_wan.tethered_ifname, &(data_iptype->if_index_tether));
			data_iptype->iptype = event_wan.ip;
			IPACM_LOG(IPACM_LOG_DEBUG, "Received WAN_UPSTREAM_ROUTE_DEL: fid(%d) ip-type(%d)\n", data_iptype->if_index, data_iptype->iptype);
			evt_data.event = IPA_WAN_UPSTREAM_ROUTE_DEL_EVENT;
			evt_data.evt_data = data_iptype;
			break;
		/* End of adding for 8994 Android case */

		/* Add for embms case */
		case WAN_EMBMS_CONNECT:
			memcpy(&event_wan, buffer + sizeof(struct ipa_msg_meta), sizeof(struct ipa_wan_msg));
			IPACM_LOG(IPACM_LOG_DEBUG,"Received WAN_EMBMS_CONNECT name: %s\n",event_wan.upstream_ifname);
			data_fid = (ipacm_event_data_fid *)malloc(sizeof(ipacm_event_data_fid));
			if(data_fid == NULL)
			{
				IPACM_LOG(IPACM_LOG_ERR,"unable to allocate memory for event data_fid\n");
				goto done;
			}
			ipa_get_if_index(event_wan.upstream_ifname, &(data_fid->if_index));
			evt_data.event = IPA_WAN_EMBMS_LINK_UP_EVENT;
			evt_data.evt_data = data_fid;
			break;

		case WLAN_SWITCH_TO_SCC:
			IPACM_LOG(IPACM_LOG_DEBUG, "Received WLAN_SWITCH_TO_SCC\n");
		case WLAN_WDI_ENABLE:
			IPACM_LOG(IPACM_LOG_DEBUG, "Received WLAN_WDI_ENABLE\n");
			if (IPACM_Iface::ipacmcfg->isMCC_Mode == true)
			{
				IPACM_Iface::ipacmcfg->isMCC_Mode = false;
				evt_data.event = IPA_WLAN_SWITCH_TO_SCC;
				break;
			}
			continue;
		case WLAN_SWITCH_TO_MCC:
			IPACM_LOG(IPACM_LOG_DEBUG, "Received WLAN_SWITCH_TO_MCC\n");
		case WLAN_WDI_DISABLE:
			IPACM_LOG(IPACM_LOG_DEBUG, "Received WLAN_WDI_DISABLE\n");
			if (IPACM_Iface::ipacmcfg->isMCC_Mode == false)
			{
				IPACM_Iface::ipacmcfg->isMCC_Mode = true;
				evt_data.event = IPA_WLAN_SWITCH_TO_MCC;
				break;
			}
			continue;

		case IPA_TETHERING_STATS_UPDATE_STATS:
			memcpy(&event_data_stats, buffer + sizeof(struct ipa_msg_meta), sizeof(struct ipa_get_data_stats_resp_msg_v01));
			data_tethering_stats = (ipa_get_data_stats_resp_msg_v01 *)malloc(sizeof(struct ipa_get_data_stats_resp_msg_v01));
			if(data_tethering_stats == NULL)
			{
				IPACM_LOG(IPACM_LOG_ERR,"unable to allocate memory for event data_tethering_stats\n");
				goto done;
			}
			memcpy(data_tethering_stats,
					 &event_data_stats,
						 sizeof(struct ipa_get_data_stats_resp_msg_v01));
			IPACM_LOG(IPACM_LOG_DEBUG,"Received IPA_TETHERING_STATS_UPDATE_STATS ipa_stats_type: %d\n",data_tethering_stats->ipa_stats_type);
			IPACM_LOG(IPACM_LOG_DEBUG,"Received %d UL, %d DL pipe stats\n",data_tethering_stats->ul_src_pipe_stats_list_len, data_tethering_stats->dl_dst_pipe_stats_list_len);
			evt_data.event = IPA_TETHERING_STATS_UPDATE_EVENT;
			evt_data.evt_data = data_tethering_stats;
			break;

		case IPA_TETHERING_STATS_UPDATE_NETWORK_STATS:
			memcpy(&event_network_stats, buffer + sizeof(struct ipa_msg_meta), sizeof(struct ipa_get_apn_data_stats_resp_msg_v01));
			data_network_stats = (ipa_get_apn_data_stats_resp_msg_v01 *)malloc(sizeof(ipa_get_apn_data_stats_resp_msg_v01));
			if(data_network_stats == NULL)
			{
				IPACM_LOG(IPACM_LOG_ERR,"unable to allocate memory for event data_network_stats\n");
				goto done;
			}
			memcpy(data_network_stats,
					 &event_network_stats,
						 sizeof(struct ipa_get_apn_data_stats_resp_msg_v01));
			IPACM_LOG(IPACM_LOG_DEBUG,"Received %d apn network stats \n", data_network_stats->apn_data_stats_list_len);
			evt_data.event = IPA_NETWORK_STATS_UPDATE_EVENT;
			evt_data.evt_data = data_network_stats;
			break;
#ifdef FEATURE_IPACM_PER_CLIENT_STATS
		case IPA_PER_CLIENT_STATS_CONNECT_EVENT:
			IPACM_LOG(IPACM_LOG_INFO,"Received IPA_PER_CLIENT_STATS_CONNECT_EVENT\n");
			memcpy(&event_lan_client, buffer + sizeof(struct ipa_msg_meta), sizeof(struct ipa_lan_client_msg));
			data = (ipacm_event_data_mac *)malloc(sizeof(ipacm_event_data_mac));
			if(data == NULL)
			{
				IPACM_LOG(IPACM_LOG_ERR,"unable to allocate memory for event data\n");
				goto done;
			}
			memcpy(data->mac_addr,
						 event_lan_client.mac,
						 sizeof(event_lan_client.mac));
			ipa_get_if_index(event_lan_client.lanIface, &(data->if_index));
			IPACM_Iface::ipacmcfg->stats_client_info(data->mac_addr, true);
			evt_data.event = IPA_LAN_CLIENT_CONNECT_EVENT;
			evt_data.evt_data = data;
			break;

		case IPA_PER_CLIENT_STATS_DISCONNECT_EVENT:
			IPACM_LOG(IPACM_LOG_INFO, "Received IPA_PER_CLIENT_STATS_DISCONNECT_EVENT\n");
			memcpy(&event_lan_client, buffer + sizeof(struct ipa_msg_meta), sizeof(struct ipa_lan_client_msg));
			data = (ipacm_event_data_mac *)malloc(sizeof(ipacm_event_data_mac));
			if(data == NULL)
			{
				IPACM_LOG(IPACM_LOG_ERR,"unable to allocate memory for event data\n");
				goto done;
			}
			memcpy(data->mac_addr,
						 event_lan_client.mac,
						 sizeof(event_lan_client.mac));
			ipa_get_if_index(event_lan_client.lanIface, &(data->if_index));
			IPACM_Iface::ipacmcfg->stats_client_info(data->mac_addr, false);
			evt_data.event = IPA_LAN_CLIENT_DISCONNECT_EVENT;
			evt_data.evt_data = data;
			break;
#endif
#ifdef FEATURE_L2TP
		case ADD_L2TP_VLAN_MAPPING:
			memcpy(&mapping, buffer + sizeof(struct ipa_msg_meta), sizeof(mapping));
			IPACM_Iface::ipacmcfg->add_l2tp_vlan_mapping(&mapping);
			continue;

		case DEL_L2TP_VLAN_MAPPING:
			memcpy(&mapping, buffer + sizeof(struct ipa_msg_meta), sizeof(mapping));
			IPACM_Iface::ipacmcfg->del_l2tp_vlan_mapping(&mapping);
			continue;
#endif //#ifdef FEATURE_L2TP
#if defined(FEATURE_SOCKSv5) && defined(IPA_SOCKV5_EVENT_MAX)
		case IPA_SOCKV5_ADD:
			/* enable socksv5 */
			IPACM_Iface::ipacmcfg->ipacm_socksv5_enable = TRUE;
			IPACM_Iface::ipacmcfg->ipa_ipv6ct_max_entries = 500;

			IPACM_LOG(IPACM_LOG_INFO, "Received IPA_SOCKV5_ADD (%d) \n", IPACM_Iface::ipacmcfg->ipacm_socksv5_enable);
			memcpy(&add_socksv5_info, buffer + sizeof(struct ipa_msg_meta), sizeof(add_socksv5_info));

			if (add_socksv5_info.ul_in.ip_type == IPA_IP_v4)
			{
				IPACM_LOG(IPACM_LOG_ERR, "not support inner ipv4 connections \n");
				continue;
			}
			/* adjust network order */
			if (add_socksv5_info.ul_in.ip_type == IPA_IP_v6)
			{
				add_socksv5_info.ul_in.ipv6_src[0] = ntohl(add_socksv5_info.ul_in.ipv6_src[0]);
				add_socksv5_info.ul_in.ipv6_src[1] = ntohl(add_socksv5_info.ul_in.ipv6_src[1]);
				add_socksv5_info.ul_in.ipv6_src[2] = ntohl(add_socksv5_info.ul_in.ipv6_src[2]);
				add_socksv5_info.ul_in.ipv6_src[3] = ntohl(add_socksv5_info.ul_in.ipv6_src[3]);
				add_socksv5_info.ul_in.ipv6_dst[0] = ntohl(add_socksv5_info.ul_in.ipv6_dst[0]);
				add_socksv5_info.ul_in.ipv6_dst[1] = ntohl(add_socksv5_info.ul_in.ipv6_dst[1]);
				add_socksv5_info.ul_in.ipv6_dst[2] = ntohl(add_socksv5_info.ul_in.ipv6_dst[2]);
				add_socksv5_info.ul_in.ipv6_dst[3] = ntohl(add_socksv5_info.ul_in.ipv6_dst[3]);
			}
			if (add_socksv5_info.dl_in.ip_type == IPA_IP_v6)
			{
				add_socksv5_info.dl_in.ipv6_src[0] = ntohl(add_socksv5_info.dl_in.ipv6_src[0]);
				add_socksv5_info.dl_in.ipv6_src[1] = ntohl(add_socksv5_info.dl_in.ipv6_src[1]);
				add_socksv5_info.dl_in.ipv6_src[2] = ntohl(add_socksv5_info.dl_in.ipv6_src[2]);
				add_socksv5_info.dl_in.ipv6_src[3] = ntohl(add_socksv5_info.dl_in.ipv6_src[3]);
				add_socksv5_info.dl_in.ipv6_dst[0] = ntohl(add_socksv5_info.dl_in.ipv6_dst[0]);
				add_socksv5_info.dl_in.ipv6_dst[1] = ntohl(add_socksv5_info.dl_in.ipv6_dst[1]);
				add_socksv5_info.dl_in.ipv6_dst[2] = ntohl(add_socksv5_info.dl_in.ipv6_dst[2]);
				add_socksv5_info.dl_in.ipv6_dst[3] = ntohl(add_socksv5_info.dl_in.ipv6_dst[3]);
			}
			else if(add_socksv5_info.dl_in.ip_type == IPA_IP_v4)
			{
				add_socksv5_info.dl_in.ipv4_src = ntohl(add_socksv5_info.dl_in.ipv4_src);
				add_socksv5_info.dl_in.ipv4_dst = ntohl(add_socksv5_info.dl_in.ipv4_dst);
				IPACM_LOG(IPACM_LOG_DEBUG,"dst_ipv4 addr:0x%x src_ipv4 addr:0x%x\n",
					add_socksv5_info.dl_in.ipv4_dst,
					add_socksv5_info.dl_in.ipv4_src);
			}

			if (IPACM_Iface::ipacmcfg->socksv5_conn.size() == 0)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "socksv5_conn size %zu \n", IPACM_Iface::ipacmcfg->socksv5_conn.size());
				IPACM_LOG(IPACM_LOG_DEBUG, "src_ipv6 addr:0x%x:%x:%x:%x\n",
					add_socksv5_info.ul_in.ipv6_src[0],
					add_socksv5_info.ul_in.ipv6_src[1],
					add_socksv5_info.ul_in.ipv6_src[2],
					add_socksv5_info.ul_in.ipv6_src[3]);
				IPACM_LOG(IPACM_LOG_DEBUG, "dst_ipv6 addr:0x%x:%x:%x:%x\n",
					add_socksv5_info.ul_in.ipv6_dst[0],
					add_socksv5_info.ul_in.ipv6_dst[1],
					add_socksv5_info.ul_in.ipv6_dst[2],
					add_socksv5_info.ul_in.ipv6_dst[3]);
				/* update client ipv6 */
				IPACM_Iface::ipacmcfg->update_socksv5_client_v6_addr(add_socksv5_info.ul_in.ipv6_src);
				IPACM_LOG(IPACM_LOG_DEBUG, "socksv5_conn size %d \n", IPACM_Iface::ipacmcfg->socksv5_conn.size());

				data_event_conn = (ipacm_event_connection *)malloc(sizeof(ipacm_event_connection));
				if(data_event_conn == NULL)
				{
					IPACM_LOG(IPACM_LOG_ERR,"unable to allocate memory for event_wlan data_event_conn\n");
					goto done;
				}
				data_event_conn->iptype = add_socksv5_info.ul_in.ip_type;
				data_event_conn->src_ipv6_addr[0] = add_socksv5_info.ul_in.ipv6_src[0];
				data_event_conn->src_ipv6_addr[1] = add_socksv5_info.ul_in.ipv6_src[1];
				data_event_conn->src_ipv6_addr[2] = add_socksv5_info.ul_in.ipv6_src[2];
				data_event_conn->src_ipv6_addr[3] = add_socksv5_info.ul_in.ipv6_src[3];
				data_event_conn->dst_ipv6_addr[0] = add_socksv5_info.ul_in.ipv6_dst[0];
				data_event_conn->dst_ipv6_addr[1] = add_socksv5_info.ul_in.ipv6_dst[1];
				data_event_conn->dst_ipv6_addr[2] = add_socksv5_info.ul_in.ipv6_dst[2];
				data_event_conn->dst_ipv6_addr[3] = add_socksv5_info.ul_in.ipv6_dst[3];
				evt_data.event = IPA_HANDLE_SOCKSv5_UP;
				evt_data.evt_data = data_event_conn;
				/* finish command queue */
				IPACM_LOG(IPACM_LOG_DEBUG, "Posting IPA_HANDLE_SOCKSv5_UP event:%d\n", evt_data.event);
				IPACM_EvtDispatcher::PostEvt(&evt_data);
			}
				IPACM_LOG(IPACM_LOG_DEBUG,"socksv5_conn size %zu \n", IPACM_Iface::ipacmcfg->socksv5_conn.size());
				IPACM_Iface::ipacmcfg->add_socksv5_conn(&add_socksv5_info);
			continue;

		case IPA_SOCKV5_DEL:
			IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_SOCKV5_DEL \n");
			memcpy(&del_socksv5_info, buffer + sizeof(struct ipa_msg_meta), sizeof(del_socksv5_info));
			IPACM_Iface::ipacmcfg->del_socksv5_conn(&del_socksv5_info);

			if (IPACM_Iface::ipacmcfg->socksv5_conn.size() == 0)
			{
				IPACM_Iface::ipacmcfg->ipacm_socksv5_enable = false;
				evt_data.event = IPA_HANDLE_SOCKSv5_DOWN;
				evt_data.evt_data = NULL;
				break;
			}
			else
			{
				IPACM_LOG(IPACM_LOG_DEBUG,"socksv5_conn size %zu \n", IPACM_Iface::ipacmcfg->socksv5_conn.size());
				continue;
			}
#endif //defined(FEATURE_SOCKSv5) && defined(IPA_SOCKV5_EVENT_MAX)
		case IPA_GSB_CONNECT:
			event_gsb = (ipa_ioc_gsb_info *) (buffer + sizeof(struct ipa_msg_meta));
			IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_GSB_CONNECT name: %s\n",event_gsb->name);
            		data_fid = (ipacm_event_data_fid *)malloc(sizeof(ipacm_event_data_fid));
			if(data_fid == NULL)
			{
				IPACM_LOG(IPACM_LOG_ERR,"unable to allocate memory for event_gsb\n");
				goto done;
			}
			ipa_get_if_index(event_gsb->name, &(data_fid->if_index));
			evt_data.event = IPA_USB_LINK_UP_EVENT;
			evt_data.evt_data = data_fid;
			break;

		case IPA_GSB_DISCONNECT:
			event_gsb = (ipa_ioc_gsb_info *)(buffer + sizeof(struct ipa_msg_meta));
			IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_GSB_DISCONNECT name: %s\n",event_gsb->name);
			data_fid = (ipacm_event_data_fid *)malloc(sizeof(ipacm_event_data_fid));
			if(data_fid == NULL)
			{
				IPACM_LOG(IPACM_LOG_ERR,"unable to allocate memory for event_gsb\n");
				goto done;
			}
			ipa_get_if_index(event_gsb->name, &(data_fid->if_index));
			evt_data.event = IPA_LINK_DOWN_EVENT;
			evt_data.evt_data = data_fid;
			break;

		case IPA_PDN_IP_PASSTHROUGH_MODE_CONFIG:
			pdn_info = (ipa_ioc_pdn_config *)(buffer + sizeof(struct ipa_msg_meta));
			IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_PDN_IP_PASSTHROUGH_MODE_CONFIG name: %s, default_pdn: %d, type: %d, enable: %d, VLAN ID: %d, Nat config: %d and PDN IP: 0x%x!\n",
				pdn_info->dev_name, pdn_info->default_pdn, pdn_info->pdn_cfg_type, pdn_info->enable, pdn_info->u.passthrough_cfg.vlan_id,
				pdn_info->u.passthrough_cfg.skip_nat, htonl(pdn_info->u.passthrough_cfg.pdn_ip_addr));
			IPACM_LOG(IPACM_LOG_DEBUG, "Received mac_addr MAC %02x:%02x:%02x:%02x:%02x:%02x\n",
							 pdn_info->u.passthrough_cfg.client_mac_addr[0],
							 pdn_info->u.passthrough_cfg.client_mac_addr[1],
							 pdn_info->u.passthrough_cfg.client_mac_addr[2],
							 pdn_info->u.passthrough_cfg.client_mac_addr[3],
							 pdn_info->u.passthrough_cfg.client_mac_addr[4],
							 pdn_info->u.passthrough_cfg.client_mac_addr[5]);

			/* Update IP Passthrough config. */
			evt_data.event = IPA_IP_PASS_UPDATE_EVENT;
			ip_pass_pdn_data = (ipacm_event_ip_pass_pdn_info *)malloc(sizeof(ipacm_event_ip_pass_pdn_info));
			if(!ip_pass_pdn_data)
			{
				IPACM_LOG(IPACM_LOG_ERR, "unable to allocate memory for pdn_config\n");
				goto done;
			}
			ipa_get_if_index(pdn_info->dev_name, &(ip_pass_pdn_data->if_index));
			IPACM_Iface::ipacmcfg->ip_pass_config_update(pdn_info, ip_pass_pdn_data->if_index);
			ip_pass_pdn_data->skip_nat = pdn_info->u.passthrough_cfg.skip_nat;
			ip_pass_pdn_data->pdn_ip_addr = htonl(pdn_info->u.passthrough_cfg.pdn_ip_addr);
			ip_pass_pdn_data->VlanID = pdn_info->u.passthrough_cfg.vlan_id;
			ip_pass_pdn_data->enable = pdn_info->enable;
			evt_data.evt_data = ip_pass_pdn_data;
			break;

		case IPA_PDN_IP_COLLISION_MODE_CONFIG:
			pdn_info = (ipa_ioc_pdn_config *)(buffer + sizeof(struct ipa_msg_meta));
			IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_PDN_IP_COLLISION_MODE_CONFIG name: %s, default_pdn: %d, type: %d, enable: %d and PDN IP: 0x%x!\n",
				pdn_info->dev_name, pdn_info->default_pdn, pdn_info->pdn_cfg_type, pdn_info->enable, htonl(pdn_info->u.collison_cfg.pdn_ip_addr));

			evt_data.event = IPA_IP_COLLISION_UPDATE_EVENT;
			ip_collision_pdn_data = (ipacm_event_ip_collision_pdn_info *)malloc(sizeof(ipacm_event_ip_collision_pdn_info));
			/* Update IP Collision config. */
			IPACM_Iface::ipacmcfg->ip_collision_config_update(pdn_info);
			if(!ip_collision_pdn_data)
			{
				IPACM_LOG(IPACM_LOG_ERR, "unable to allocate memory for pdn_config\n");
				return NULL;
			}

			ip_collision_pdn_data->enable = pdn_info->enable;
			ip_collision_pdn_data->pdn_ip_addr = htonl(pdn_info->u.collison_cfg.pdn_ip_addr);
			ip_collision_pdn_data->VlanID = pdn_info->u.collison_cfg.vlan_id;
			strlcpy(ip_collision_pdn_data->dev_name, pdn_info->dev_name, IPA_RESOURCE_NAME_MAX);
			evt_data.evt_data = ip_collision_pdn_data;
			ipa_get_if_index(pdn_info->dev_name, &(ip_collision_pdn_data->if_index));
			break;

#ifdef FEATURE_STATIC_POLICY
		case IPA_PDN_DSCP_ADD_EVENT:
			pdn_dscp_info = (ipa_ioc_pdn_dscp_map_info *)
				(buffer + sizeof(struct ipa_msg_meta));
			IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_PDN_DSCP_ADD_EVENT add: %d\n",pdn_dscp_info->add);
			IPACM_Iface::ipacmcfg->pdn_dscp_config_update(pdn_dscp_info);
			continue;

		case IPA_PDN_DSCP_DEL_EVENT:
			pdn_dscp_info = (ipa_ioc_pdn_dscp_map_info *)
				(buffer + sizeof(struct ipa_msg_meta));
			IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_PDN_DSCP_DEL_EVENT add: %d\n",pdn_dscp_info->add);
			IPACM_Iface::ipacmcfg->pdn_dscp_config_update(pdn_dscp_info);
			continue;
#endif

#ifdef IPA_IOC_SET_MAC_FLT
		case IPA_MAC_FLT_EVENT:
			if (IPACM_Iface::ipacmcfg->ipacm_flt_enable != IPACM_SW_FLT)
			{
				event_mac_flt = (ipa_ioc_mac_client_list_type *)(buffer + sizeof(struct ipa_msg_meta));
				IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_MAC_FLT_EVENT having flt state %d\n", event_mac_flt->flt_state);

				IPACM_Iface::ipacmcfg->mac_flt_info(event_mac_flt);
				IPACM_LOG(IPACM_LOG_DEBUG, "map updated with current input \n");
				data_fid = (ipacm_event_data_fid *)malloc(sizeof(ipacm_event_data_fid));
				if(data_fid == NULL)
				{
					IPACM_LOG(IPACM_LOG_ERR, "unable to allocate memory for mac_flt_event\n");
					goto done;
				}
				evt_data.event = IPA_MAC_ADD_DEL_FLT_EVENT;
				evt_data.evt_data = NULL;
				IPACM_Iface::ipacmcfg->ipacm_flt_enable = IPACM_MAC_FLT;
			}
			else{
				IPACM_LOG(IPACM_LOG_DEBUG, "Ignored IPA_MAC_FLT_EVENT in sw_flt mode %d\n", IPACM_Iface::ipacmcfg->ipacm_flt_enable);
			}
			break;
#endif
#ifdef IPA_IOC_SET_SW_FLT
		case IPA_SW_FLT_EVENT:
			if (IPACM_Iface::ipacmcfg->ipacm_flt_enable != IPACM_MAC_FLT)
			{
				sw_flt = (ipa_sw_flt_list_type *)(buffer + sizeof(struct ipa_msg_meta));
				IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_SW_FLT_EVENT mac_enable %d ipv4_segs_enable %d iface_enable %d\n",
				sw_flt->mac_enable,
				sw_flt->ipv4_segs_enable,
				sw_flt->iface_enable);

				IPACM_Iface::ipacmcfg->sw_flt_info(sw_flt);
				IPACM_LOG(IPACM_LOG_DEBUG, "map updated with current input \n");
				data_fid = (ipacm_event_data_fid *)malloc(sizeof(ipacm_event_data_fid));
				if(data_fid == NULL)
				{
					IPACM_LOG(IPACM_LOG_ERR, "unable to allocate memory for mac_flt_event\n");
					goto done;
				}
				evt_data.event = IPA_MAC_ADD_DEL_FLT_EVENT;
				evt_data.evt_data = NULL;
				IPACM_Iface::ipacmcfg->ipacm_flt_enable = IPACM_SW_FLT;
			}
			else{
				IPACM_LOG(IPACM_LOG_DEBUG, "Ignored IPA_MAC_FLT_EVENT in mac_flt mode %d\n", IPACM_Iface::ipacmcfg->ipacm_flt_enable);
			}
			break;
#endif
#ifdef IPA_IOC_SET_IPPT_SW_FLT
		case IPA_IPPT_SW_FLT_EVENT:
			ippt_sw_flt_list = (ipa_ippt_sw_flt_list_type *)(buffer + sizeof(struct ipa_msg_meta));
			IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_IPPT_SW_FLT_EVENT ipv4_enable %d(num:%d) port_enable %d(num:%d)\n",
				ippt_sw_flt_list->ipv4_enable,
				ippt_sw_flt_list->num_of_ipv4,
				ippt_sw_flt_list->port_enable,
				ippt_sw_flt_list->num_of_port);

			ippt_sw_flt_list_info = (ipa_ippt_sw_flt_list_type *)malloc(sizeof(ipa_ippt_sw_flt_list_type));
			if(ippt_sw_flt_list_info == NULL)
			{
				IPACM_LOG(IPACM_LOG_ERR,"Failed to allocate memory.\n");
				return NULL;
			}
			memcpy(ippt_sw_flt_list_info, ippt_sw_flt_list, sizeof(struct ipa_ippt_sw_flt_list_type));
			evt_data.event = IPA_IPPT_SW_FLT_LIST_UPDATE_EVENT;
			evt_data.evt_data = ippt_sw_flt_list_info;
			break;
#endif

#ifdef IPA_IOCTL_SET_PKT_THRESHOLD
		case IPA_PKT_THRESHOLD_EVENT:
			pkt_th = (ipa_set_pkt_threshold *)(buffer + sizeof(struct ipa_msg_meta));
			IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_PKT_THRESHOLD_EVENT enable %d threshold %d\n",
				pkt_th->pkt_threshold_enable, pkt_th->pkt_threshold);
			pkt_th_info = (ipa_set_pkt_threshold *)malloc(sizeof(ipa_set_pkt_threshold));
			if(pkt_th_info == NULL)
			{
				IPACM_LOG(IPACM_LOG_ERR,"Failed to allocate memory.\n");
				return NULL;
			}
			memcpy(pkt_th_info, pkt_th, sizeof(struct ipa_set_pkt_threshold));
			evt_data.event = IPA_PKT_THRESHOLD_UPDATE_EVENT;
			evt_data.evt_data = pkt_th_info;
			break;
#endif
		case IPA_MOVE_NAT_TABLE:
			move_nat = (struct ipa_move_nat_req_msg_v01 *)(buffer + sizeof(struct ipa_msg_meta));
			IPACM_LOG(IPACM_LOG_DEBUG, "received IPA_MOVE_NAT_TABLE direction %s\n",
				move_nat->nat_move_direction == QMI_IPA_MOVE_NAT_TO_DDR_V01 ? "TO_DDR" : "TO_SRAM");
			move_nat_data = (ipacm_event_move_nat *)malloc(sizeof(ipacm_event_move_nat));
			if(move_nat_data == NULL)
			{
				IPACM_LOG(IPACM_LOG_ERR,"unable to allocate memory for move_nat_tbl_evnt\n");
				return NULL;
			}

			move_nat_data->nat_move_direction = move_nat->nat_move_direction;

			evt_data.event = IPA_MOVE_NAT_TBL_EVENT;
			evt_data.evt_data = move_nat_data;
			break;

#ifdef FEATURE_EoGRE
		case IPA_EoGRE_UP_EVENT: {
			IPACM_LOG(IPACM_LOG_DEBUG, "Received an IPA_EoGRE_UP_EVENT\n");

			if ( IPACM_Iface::ipacmcfg->eogre_enabled == true )
			{
				IPACM_LOG(IPACM_LOG_ERR, "Can't enable eogre when it's already enabled\n");
				break;
			}

			/*
			 * The logic below is to check that we've been sent vaild,
			 * non-empty ipa_ipgre_info data.
			 */
			ipa_ipgre_info null_ipgre_info;
			ipa_ipgre_info new_ipgre_info;
			bool           new_contains_nulls;

			/*
			 * Get the new data from the message...
			 */
			memcpy(
				&new_ipgre_info,
				buffer + sizeof(struct ipa_msg_meta),
				sizeof(ipa_ipgre_info));

			/*
			 * Determine if the new message contains nulls...
			 */
			memset(&null_ipgre_info, 0, sizeof(null_ipgre_info));

			new_contains_nulls =
				! memcmp(&new_ipgre_info, &null_ipgre_info, sizeof(ipa_ipgre_info));

			if ( new_contains_nulls )
			{
				IPACM_LOG(IPACM_LOG_ERR, "Inbound ipa_ipgre_info on IPA_EoGRE_UP_EVENT is empty/NULL\n");
				break;
			}
			else /* ( ! new_contains_nulls ) */
			{
				IPACM_Iface::ipacmcfg->eogre_enabled = true;

				if ( new_ipgre_info.iptype == IPA_IP_v4 )
				{
					/* check if ipv4 src and dst is valid */
					if (new_ipgre_info.ipv4_src == 0 || new_ipgre_info.ipv4_dst == 0)
					{
						IPACM_LOG(IPACM_LOG_ERR, "invalid GRE ipv4 addr, mark ipacmcfg->eogre_enabled = false \n");
						IPACM_Iface::ipacmcfg->eogre_enabled = false;
						break;
					}

					IPACM_Iface::addr2host(IPA_IP_v4, &new_ipgre_info.ipv4_src);
					IPACM_Iface::addr2host(IPA_IP_v4, &new_ipgre_info.ipv4_dst);

					IPACM_LOG_IP_ADDR(
						"The eogre src address (host order) on conversion from input:",
						IPA_IP_v4,
						&new_ipgre_info.ipv4_src);

					IPACM_LOG_IP_ADDR(
						"The eogre dst address (host order) on conversion from input:",
						IPA_IP_v4,
						&new_ipgre_info.ipv4_dst);
				}
				else
				{
					/* check if ipv6 src and dst is valid */
					if ((new_ipgre_info.ipv6_src[0] == 0 && new_ipgre_info.ipv6_src[1] == 0
						&& new_ipgre_info.ipv6_src[2] == 0 && new_ipgre_info.ipv6_src[3] == 0) ||
						(new_ipgre_info.ipv6_dst[0] == 0 && new_ipgre_info.ipv6_dst[1] == 0
						&& new_ipgre_info.ipv6_dst[2] == 0 && new_ipgre_info.ipv6_dst[3] == 0))
					{
						IPACM_LOG(IPACM_LOG_ERR, "invalid GRE ipv6 addr, mark ipacmcfg->eogre_enabled = false \n");
						IPACM_Iface::ipacmcfg->eogre_enabled = false;
						break;
					}

					IPACM_Iface::addr2host(IPA_IP_v6, &new_ipgre_info.ipv6_src);
					IPACM_Iface::addr2host(IPA_IP_v6, &new_ipgre_info.ipv6_dst);

					IPACM_LOG_IP_ADDR(
						"The eogre src address (host order) on conversion from input:",
						IPA_IP_v6,
						&new_ipgre_info.ipv6_src);

					IPACM_LOG_IP_ADDR(
						"The eogre dst address (host order) on conversion from input:",
						IPA_IP_v6,
						&new_ipgre_info.ipv6_dst);
				}

				memcpy(
					&(IPACM_Iface::ipacmcfg->eogre_info),
					&new_ipgre_info,
					sizeof(ipa_ipgre_info));
			}

			evt_data.event    = IPA_HANDLE_EoGRE_UP;
			evt_data.evt_data = 0;
		}
			break;

		case IPA_EoGRE_DOWN_EVENT:
			IPACM_LOG(IPACM_LOG_DEBUG, "Received an IPA_EoGRE_DOWN_EVENT\n");

			if ( IPACM_Iface::ipacmcfg->eogre_enabled == false )
			{
				IPACM_LOG(IPACM_LOG_ERR, "Can't disable eogre when it's already disabled\n");
				break;
			}

			IPACM_Iface::ipacmcfg->eogre_enabled = false;

			evt_data.event    = IPA_HANDLE_EoGRE_DOWN;
			evt_data.evt_data = 0;

			break;

		case IPA_EoGRE_NOTIFY_EVENT:
			IPACM_LOG(IPACM_LOG_DEBUG, "Received an IPA_EoGRE_NOTIFY_EVENT\n");

			if ( IPACM_Iface::ipacmcfg->eogre_enabled == false )
			{
				IPACM_LOG(IPACM_LOG_ERR, "eogre tunnel is not up yet, no work need to be done\n");
				break;
			}

			evt_data.event    = IPA_HANDLE_EoGRE_DOWN;
			evt_data.evt_data = 0;
			IPACM_LOG(IPACM_LOG_DEBUG, "srinu Posting IPA_HANDLE_EoGRE_DOWN \n");
			IPACM_EvtDispatcher::PostEvt(&evt_data);

			evt_data.event    = IPA_HANDLE_EoGRE_UP;
			evt_data.evt_data = 0;
			IPACM_LOG(IPACM_LOG_DEBUG, "srinu Posting IPA_HANDLE_EoGRE_UP \n");
			IPACM_EvtDispatcher::PostEvt(&evt_data);

			continue;
#endif

		case IPA_MACSEC_ADD_EVENT:
		case IPA_MACSEC_DEL_EVENT:
			IPACM_LOG(IPACM_LOG_DEBUG, "Received an %s\n",
				event_hdr.msg_type == IPA_MACSEC_ADD_EVENT ? "IPA_MACSEC_ADD_EVENT" : "IPA_MACSEC_DEL_EVENT");

			macsec_map = (struct ipa_macsec_map *)malloc(sizeof(struct ipa_macsec_map));
			if (macsec_map == NULL)
			{
				IPACM_LOG(IPACM_LOG_ERR, "unable to allocate memory for macsec_map\n");
				goto done;
			}

			memcpy(macsec_map,
				buffer + sizeof(struct ipa_msg_meta),
				sizeof(struct ipa_macsec_map));

			IPACM_LOG(IPACM_LOG_INFO,"macsec map: %s - %s\n", macsec_map->macsec_name, macsec_map->phy_name);

			if (event_hdr.msg_type == IPA_MACSEC_ADD_EVENT &&
			    IPACM_Iface::ipacmcfg->insertOrAssignMacsecMap(macsec_map) == false ||
			    event_hdr.msg_type == IPA_MACSEC_DEL_EVENT &&
			    IPACM_Iface::ipacmcfg->delMacsecMap(macsec_map) == false)
			{
				IPACM_LOG(IPACM_LOG_ERR,"Couldn't find the mapping, ignoring this macsec handling\n");
				free(macsec_map);
				goto done;
			}

			evt_data.event = (event_hdr.msg_type == IPA_MACSEC_ADD_EVENT) ?
				IPA_HANDLE_MACSEC_ADD : IPA_HANDLE_MACSEC_DEL;
			evt_data.evt_data = macsec_map;

			break;

#ifdef IPA_IOCTL_SET_EXT_ROUTER_MODE
		case IPA_SET_EXT_ROUTER_MODE_EVENT:
			IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_SET_EXT_ROUTER_MODE_EVENT\n");

			ipa_ioc_ext_router_info ext_router_info;
			memcpy(&ext_router_info, buffer + sizeof(struct ipa_msg_meta),
				sizeof(struct ipa_ioc_ext_router_info));

			IPACM_LOG(IPACM_LOG_DEBUG, "got ext_router_info - mode:%d, pdn_name:%s\nv6_addr:0x%08x:%08x:%08x:%08x\nv6_mask:0x%08x:%08x:%08x:%08x\n",
				ext_router_info.mode, ext_router_info.pdn_name,
				ext_router_info.ipv6_addr[0], ext_router_info.ipv6_addr[1], ext_router_info.ipv6_addr[2], ext_router_info.ipv6_addr[3],
				ext_router_info.ipv6_mask[0], ext_router_info.ipv6_mask[1], ext_router_info.ipv6_mask[2], ext_router_info.ipv6_mask[3]);

			if (!strlen(ext_router_info.pdn_name)){
				IPACM_LOG(IPACM_LOG_INFO,"Received the null pdn name for IPA_SET_EXT_ROUTER_MODE_EVENT\n");
				goto done;
			}
			if (IPACM_Iface::ipacmcfg->ext_router_mode == IPA_PREFIX_DISABLED && ext_router_info.mode == IPA_PREFIX_DISABLED )
			{
				IPACM_LOG(IPACM_LOG_ERR,"IPACM is already in ext_router disabled mode\n");
				break;
			}
			else if (IPACM_Iface::ipacmcfg->ext_router_mode == IPA_PREFIX_SHARING && ext_router_info.mode == IPA_PREFIX_DELEGATION ||
				IPACM_Iface::ipacmcfg->ext_router_mode == IPA_PREFIX_DELEGATION && ext_router_info.mode == IPA_PREFIX_SHARING)
			{
				IPACM_LOG(IPACM_LOG_ERR,"IPACM cannot toggle between modes without disabling first\n");
				break;
			}
			else
			{
				/* update the mode */
				IPACM_Iface::ipacmcfg->ext_router_mode = ext_router_info.mode;
			}

			pdn_name = (char*) malloc(IPA_RESOURCE_NAME_MAX * sizeof(*pdn_name));
			if (pdn_name == NULL)
			{
				IPACM_LOG(IPACM_LOG_ERR,"unable to allocate memory for pdn_name\n");
				goto done;
			}
			strlcpy(pdn_name, ext_router_info.pdn_name, IPA_RESOURCE_NAME_MAX);

			/* cache the info */
			if (ext_router_info.mode != IPA_PREFIX_DISABLED)
			{
				if(IPACM_Iface::ipacmcfg->add_ext_router_info(&ext_router_info) == false)
				{
					IPACM_LOG(IPACM_LOG_ERR, "failed to add ext_router_info for pdn_name:%s\n", pdn_name);
					free(pdn_name);
					goto done;
				}
				/* prep the event to add the rules if neighbor entry has been added already*/
				evt_data.event = IPA_ADD_EXT_ROUTER_RULES;

			}
			else /* disable case */
			{
				/*delete the cached info*/
				if(IPACM_Iface::ipacmcfg->del_ext_router_info(pdn_name) == false) //might need to move this to LAN so we can delete rules first then remove cache
				{
					IPACM_LOG(IPACM_LOG_ERR, "failed to del ext_router_info for pdn_name:%s\n", pdn_name);
					free(pdn_name);
					goto done;
				}
				/* prep the event to delete the rules */
				evt_data.event = IPA_DEL_EXT_ROUTER_RULES;
			}
			evt_data.evt_data = pdn_name;
			break;
#endif
		case IPA_ENABLE_ETH_PDU_MODE_EVENT:
			IPACM_LOG(IPACM_LOG_DEBUG,"Received IPA_ENABLE_ETH_PDU_MODE_EVENT\n");

			if (IPACM_Iface::ipacmcfg->eth_pdu_enabled)
			{
				IPACM_LOG(IPACM_LOG_ERR, "eth pdu already enabled\n");
				break;
			}

			IPACM_Iface::ipacmcfg->eth_pdu_enabled = true;
			evt_data.event    = IPA_IPACM_DISABLE;
			break;

#ifdef FEATURE_IPA_IPSEC
		case IPA_IPSEC_UL_FLT_ADD_EVENT:
			IPACM_LOG(IPACM_LOG_DEBUG,"Received an IPA_IPSEC_UL_FLT_ADD_EVENT (%u)\n", event_hdr.msg_type);

			ipsec_ul_flt = (ipa_ioc_ipsec_ul_flt_attr *)malloc(sizeof(struct ipa_ioc_ipsec_ul_flt_attr));
			if(ipsec_ul_flt == NULL )
			{
				IPACM_LOG(IPACM_LOG_ERR,"Unable to allocate memory\n");
				goto done;
			}
			memcpy(ipsec_ul_flt, buffer + sizeof(struct ipa_msg_meta), sizeof(struct ipa_ioc_ipsec_ul_flt_attr));

			IPACM_Iface::ipacmcfg->AddIpsecUlFlt(*ipsec_ul_flt);
			evt_data.event = IPA_HANDLE_IPSEC_UL_FLT_ADD;
			evt_data.evt_data = ipsec_ul_flt;
			break;

		case IPA_IPSEC_UL_FLT_DEL_EVENT:
			IPACM_LOG(IPACM_LOG_DEBUG,"Received an IPA_IPSEC_UL_FLT_DEL_EVENT (%u)\n", event_hdr.msg_type);

			ipsec_ul_flt = (ipa_ioc_ipsec_ul_flt_attr *)malloc(sizeof(struct ipa_ioc_ipsec_ul_flt_attr));
			if(ipsec_ul_flt == NULL )
			{
				IPACM_LOG(IPACM_LOG_ERR, "Unable to allocate memory\n");
				goto done;
			}
			memcpy(ipsec_ul_flt, buffer + sizeof(struct ipa_msg_meta), sizeof(struct ipa_ioc_ipsec_ul_flt_attr));

			IPACM_Iface::ipacmcfg->DelIpsecUlFlt(*ipsec_ul_flt);
			evt_data.event = IPA_HANDLE_IPSEC_UL_FLT_DEL;
			evt_data.evt_data = ipsec_ul_flt;
			break;
#endif

		case IPA_QOS_PARAM_ADD_EVENT:
			qos_param = (ipa_ioc_qos_config *)(buffer + sizeof(struct ipa_msg_meta));
			IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_QOS_PARAM_ADD_EVENT (%s) qos enabled (%d) \n", qos_param->dev_name, IPACM_Iface::ipacmcfg->ipacm_qos_enable);

			if (IPACM_Iface::ipacmcfg->ipacm_qos_enable)
			{
				IPACM_Iface::ipacmcfg->add_qos_params_info(qos_param);
			}
			continue;

		case IPA_QOS_PARAM_DELETE_EVENT:
			qos_param = (ipa_ioc_qos_config *)(buffer + sizeof(struct ipa_msg_meta));
			IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_QOS_PARAM_DELETE_EVENT (%s) qos enabled (%d) \n", qos_param->dev_name, IPACM_Iface::ipacmcfg->ipacm_qos_enable);

			if (IPACM_Iface::ipacmcfg->ipacm_qos_enable)
			{
				IPACM_Iface::ipacmcfg->delete_qos_params_info(qos_param);
			}
			continue;

		case IPA_QOS_PARAM_FLUSH_EVENT:
			qos_param = (ipa_ioc_qos_config *)(buffer + sizeof(struct ipa_msg_meta));
			IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_QOS_PARAM_FLUSH_EVENT (%s) qos enabled (%d) \n", qos_param->dev_name, IPACM_Iface::ipacmcfg->ipacm_qos_enable);

			if (IPACM_Iface::ipacmcfg->ipacm_qos_enable)
			{
				IPACM_Iface::ipacmcfg->flush_qos_params_info(qos_param);
			}
			continue;

#ifdef FEATURE_PPPOE
		case IPA_PPPOE_ADD_MAPPING_EVENT:
			pppoe_info = (ipa_ioc_pppoe_info *)
				(buffer + sizeof(struct ipa_msg_meta));
			IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_PPPOE_ADD_MAPPING_EVENT dev_name: %s "
				"vlan_id: %d pppoe_dev_name: %s enable: %d\n",
				pppoe_info->dev_name, pppoe_info->vlan_id, pppoe_info->pppoe_dev_name,
				pppoe_info->add);
			if(pppoe_info->add)
			{
				IPACM_Iface::ipacmcfg->pppoe_config_update(pppoe_info, pppoe_info->add, 0, NULL);
				IPACM_Iface::ipacmcfg->get_pppoe_session_info(pppoe_info->pppoe_dev_name, pppoe_info->dev_name, pppoe_info->vlan_id);
				IPACM_LOG(IPACM_LOG_DEBUG, "Got ppp pdn config, Get Routes for v4 and v6\n");
				ipa_nl_send_getroute(IPA_IP_v4);
				ipa_nl_send_getroute(IPA_IP_v6);
			}
			else if(!pppoe_info->add)
			{
				IPACM_Iface::ipacmcfg->pppoe_config_update(pppoe_info, pppoe_info->add, 0, NULL);
			}
			continue;
#endif

		case IPA_DSCPREMARK_CONFIG_EVENT:
		{
			struct ipa_ioc_dscpremark_config *dscpremark_cfg;
			ipacm_event_dscpremark *dscpremark_data;

			dscpremark_cfg = (ipa_ioc_dscpremark_config *)(buffer + sizeof(struct ipa_msg_meta));
			IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_DSCPREMARK_CONFIG_EVENT enable(%d)\n",
				dscpremark_cfg->enable);

			dscpremark_data = (ipacm_event_dscpremark *)malloc(sizeof(ipacm_event_dscpremark));
			if (dscpremark_data == NULL)
			{
				IPACM_LOG(IPACM_LOG_ERR, "unable to allocate memory for dscpremark event data\n");
				goto done;
			}
			dscpremark_data->enable = (dscpremark_cfg->enable != 0);
			evt_data.event = IPA_DSCPREMARK_CONFIG_UPDATE_EVENT;
			evt_data.evt_data = dscpremark_data;
			break;
		}

		default:
			IPACM_LOG(IPACM_LOG_DEBUG, "Unhandled message type: %d\n", event_hdr.msg_type);
			continue;
		}
		/* finish command queue */
		IPACM_LOG(IPACM_LOG_DEBUG, "Posting event:%d\n", evt_data.event);
		IPACM_EvtDispatcher::PostEvt(&evt_data);
		/* push new_neighbor with netdev device internally */
		if(new_neigh_data != NULL)
		{
			IPACM_LOG(IPACM_LOG_DEBUG,"Internally post event IPA_NEW_NEIGH/DEL_NEIGH_EVENT\n");
			IPACM_EvtDispatcher::PostEvt(&new_neigh_evt);
		}
	}

done:
	(void)close(fd);
	return NULL;
}

void RegisterForSignals(bool default_handler);

#define MAX_IPACM_TRACE_STACK 40

static void IPACM_Signals_handler(int sig, siginfo_t *info, void *extra)
{
	ipacm_cmd_q_data evt_data;
	ucontext_t *p;
	void *array[MAX_IPACM_TRACE_STACK];
	int size, i;
	char **messages;

	IPACM_LOG(IPACM_LOG_WARN, "Received Signal: %d %s\n", sig, strsignal(sig));
	memset(&evt_data, 0, sizeof(evt_data));

	switch(sig)
	{
	case SIGUSR1:
		IPACM_LOG(IPACM_LOG_WARN, "Received SW_ROUTING_ENABLE request \n");
		evt_data.event = IPA_SW_ROUTING_ENABLE;
		IPACM_Iface::ipacmcfg->ipa_sw_rt_enable = true;
		break;
	case SIGUSR2:
		IPACM_LOG(IPACM_LOG_WARN, "Received SW_ROUTING_DISABLE request \n");
		evt_data.event = IPA_SW_ROUTING_DISABLE;
		IPACM_Iface::ipacmcfg->ipa_sw_rt_enable = false;
		break;
	case SIGFPE:
	case SIGSEGV:
	case SIGILL:
	case SIGBUS:
	case SIGABRT:
	case SIGTERM:
		{
		p = (ucontext_t *)extra;
		IPACM_LOG(IPACM_LOG_INFO,"siginfo address=%x\n", info->si_addr);
		IPACM_LOG(IPACM_LOG_INFO,"fault address = 0x%X\n", p->uc_mcontext.fault_address);
#ifdef FEATURE_LOW_MEMORY_TARGET
		IPACM_LOG(IPACM_LOG_INFO,"arm_pc address = 0x%X\n", p->uc_mcontext.arm_pc);
		IPACM_LOG(IPACM_LOG_INFO,"cpsr = 0x%X\n", p->uc_mcontext.arm_cpsr);
		IPACM_LOG(IPACM_LOG_INFO,"arm_sp address = 0x%X\n", p->uc_mcontext.arm_sp);
		IPACM_LOG(IPACM_LOG_INFO,"arm_lr address = 0x%X\n", p->uc_mcontext.arm_lr);
		IPACM_LOG(IPACM_LOG_INFO,"arm_r0  address = 0x%X\n", p->uc_mcontext.arm_r0);
#else
		IPACM_LOG(IPACM_LOG_INFO,"arm_pc address = 0x%X\n", p->uc_mcontext.pc);
		IPACM_LOG(IPACM_LOG_INFO,"pstate = 0x%X\n", p->uc_mcontext.pstate);
		IPACM_LOG(IPACM_LOG_INFO,"arm_sp address = 0x%X\n", p->uc_mcontext.sp);
		IPACM_LOG(IPACM_LOG_INFO,"arm_lr address = 0x%X\n", p->uc_mcontext.regs[30]);
		IPACM_LOG(IPACM_LOG_INFO,"arm_r0  address = 0x%X\n", p->uc_mcontext.regs[0]);
#endif
		size = backtrace(array, MAX_IPACM_TRACE_STACK);

		messages = backtrace_symbols(array, size);

		/* skip first stack frame (points here) */
		IPACM_LOG(IPACM_LOG_ERR,"crash stack:\n");
		for(i = 1; i < size && messages != NULL; ++i)
		{
			IPACM_LOG(IPACM_LOG_ERR,"[bt]: (%d) %s\n", i, messages[i]);
		}
		IPACM_LOG(IPACM_LOG_INFO,"return to default signal handler\n");

		/* make sure buffer is printed to stodut before we crash */
		fflush(stdout);

		free(messages);
		close(sk_info.sk_fd); /* closing netlink socket */
		/* got regular kill <PID>, kill -9 <PID> generates SIGKILL that cannot be handled by a signal handler */
		IPACM_LOG(IPACM_LOG_WARN, "IPACM process stoped, So ipa path is broken");
		if(sig == SIGTERM)
		{
			IPACM_LOG(IPACM_LOG_WARN, "IPACM gracefully requested to quit by PID %d, complying\n", info->si_pid);
			exit(-1);
		}

		/* restore to default signal handler so core dump is generated from original fault point */
		RegisterForSignals(true);
		return;
		break;
                }
	default:
		IPACM_LOG(IPACM_LOG_ERR, "unknown signal %d\n", sig);
		/* restore to default signal handler so core dump is generated from original fault point */
		RegisterForSignals(true);
		return;
	}

	/* finish command queue */
	IPACM_LOG(IPACM_LOG_DEBUG, "Posting event:%d\n", evt_data.event);
	IPACM_EvtDispatcher::PostEvt(&evt_data);
	return;
}

void RegisterForSignals(bool default_handler)
{
	struct sigaction action = {};

	printf("register signal handlers\n");

	action.sa_flags = SA_SIGINFO;
	if(default_handler)
		action.sa_handler = SIG_DFL;
	else
		action.sa_sigaction = IPACM_Signals_handler;

	if(sigaction(SIGFPE, &action, NULL) == -1) {
		printf("couldn't register for SIGFPE\n");
	}
	if(sigaction(SIGSEGV, &action, NULL) == -1) {
		printf("couldn't register for SIGSEGV\n");
	}
	if(sigaction(SIGILL, &action, NULL) == -1) {
		printf("couldn't register for SIGILL\n");
	}
	if(sigaction(SIGBUS, &action, NULL) == -1) {
		printf("couldn't register for SIGBUS\n");
	}
	if(sigaction(SIGTERM, &action, NULL) == -1) {
		printf("couldn't register for SIGTERM\n");
	}
	if(sigaction(SIGABRT, &action, NULL) == -1) {
		printf("couldn't register for SIGABRT\n");
	}
	if(sigaction(SIGUSR1, &action, NULL) == -1) {
		printf("couldn't register for SIGUSR1\n");
	}
	if(sigaction(SIGUSR2, &action, NULL) == -1) {
		printf("couldn't register for SIGUSR2\n");
	}
}

int main(int argc, char **argv)
{
	int ret;
	pthread_t netlink_thread = 0, monitor_thread = 0, ipa_driver_thread = 0;
	pthread_t cmd_queue_thread = 0;
	pthread_t netlinks_query_thread = 0;

	/* Allow toggling logs from init scripts:
	 * - Command line: --logs=0 | --logs=1 | --disable-logs | --enable-logs
	 * Do this before any logging macros are used.
	 */
	for (int i = 1; i < argc; ++i) {
		if (strcmp(argv[i], "--logs=0") == 0 || strcmp(argv[i], "--disable-logs") == 0) {
			ipacm_set_log_enabled(0);
		} else if (strcmp(argv[i], "--logs=1") == 0 || strcmp(argv[i], "--enable-logs") == 0) {
			ipacm_set_log_enabled(1);
		}
	}

	/* check if ipacm is already running or not */
	ipa_is_ipacm_running();
	IPACM_LOG(IPACM_LOG_DEBUG,"In main()\n");
	IPACM_LOG(IPACM_LOG_ERR, "debug deleting ipacm.pid file\n");
	char cmd[200] = {0};
	snprintf(cmd, 200, "rm -rf /var/run/data/monitor/ipacmd.pid");
	system(cmd);
#ifdef FEATURE_IPACM_RESTART
	IPACM_LOG(IPACM_LOG_DEBUG, "RESET IPA-HW Rules\n");
	ipa_reset();
	IPACM_LOG(IPACM_LOG_DEBUG, "RESET completed\n");

#endif

#ifdef IPA_HW_FNR_STATS
	IPACM_Iface::ipacmcfg->alloc_fnr_counter();
	IPACM_LOG(IPACM_LOG_DEBUG, "Reallocation FNR Counter: Done\n");
#endif

	IPACM_IfaceManager *ifacemgr = new IPACM_IfaceManager();
	IPACM_Neighbor *neigh = new IPACM_Neighbor();

#ifdef FEATURE_ETH_BRIDGE_LE
	IPACM_LanToLan* lan2lan = IPACM_LanToLan::get_instance();
#endif

#ifdef FEATURE_IPACM_RESTART
	IPACM_LOG(IPACM_LOG_DEBUG, "RESTORE IPA Clients Event.\n");
	ipa_query_driver_event();
#endif

	IPACM_ConntrackClient *cc = IPACM_ConntrackClient::GetInstance();
	CtList = new IPACM_ConntrackListener();

	/* Query bridge FDB to populate neighbor cache and create interfaces if missed any*/
	neigh->update_neigh_cache();

	IPACM_LOG(IPACM_LOG_INFO,"Staring IPA main\n");
	IPACM_LOG(IPACM_LOG_DEBUG,"ipa_cmdq_successful\n");


	RegisterForSignals(false);

	if (IPACM_SUCCESS == cmd_queue_thread)
	{
		ret = pthread_create(&cmd_queue_thread, NULL, MessageQueue::Process, NULL);
		if (IPACM_SUCCESS != ret)
		{
			IPACM_LOG(IPACM_LOG_ERR, "unable to create command queue thread\n");
			return ret;
		}
		IPACM_LOG(IPACM_LOG_INFO, "created command queue thread\n");
		if(pthread_setname_np(cmd_queue_thread, "cmd queue") != 0)
		{
			IPACM_LOG(IPACM_LOG_ERR, "unable to set thread name\n");
		}
	}

	if (IPACM_SUCCESS == netlink_thread)
	{
		ret = pthread_create(&netlink_thread, NULL, netlink_start, NULL);
		if (IPACM_SUCCESS != ret)
		{
			IPACM_LOG(IPACM_LOG_ERR, "unable to create netlink thread\n");
			return ret;
		}
		IPACM_LOG(IPACM_LOG_INFO, "created netlink thread\n");
		if(pthread_setname_np(netlink_thread, "netlink socket") != 0)
		{
			IPACM_LOG(IPACM_LOG_ERR, "unable to set thread name\n");
		}
	}

	/* Enable Firewall support only on MDM targets */
#ifndef FEATURE_IPA_ANDROID
	if (IPACM_SUCCESS == monitor_thread)
	{
		ret = pthread_create(&monitor_thread, NULL, firewall_monitor, NULL);
		if (IPACM_SUCCESS != ret)
		{
			IPACM_LOG(IPACM_LOG_ERR, "unable to create monitor thread\n");
			return ret;
		}
		IPACM_LOG(IPACM_LOG_INFO, "created firewall monitor thread\n");
		if(pthread_setname_np(monitor_thread, "firewall cfg process") != 0)
		{
			IPACM_LOG(IPACM_LOG_ERR, "unable to set thread name\n");
		}
	}
#endif

	if (IPACM_SUCCESS == ipa_driver_thread)
	{
		ret = pthread_create(&ipa_driver_thread, NULL, ipa_driver_msg_notifier, NULL);
		if (IPACM_SUCCESS != ret)
		{
			IPACM_LOG(IPACM_LOG_ERR, "unable to create ipa_driver_wlan thread\n");
			return ret;
		}
		IPACM_LOG(IPACM_LOG_INFO, "created ipa_driver_wlan thread\n");
		if(pthread_setname_np(ipa_driver_thread, "ipa driver ntfy") != 0)
		{
			IPACM_LOG(IPACM_LOG_ERR, "unable to set thread name\n");
		}
	}

	if ((IPACM_SUCCESS == netlinks_query_thread) && IPACM_Iface::ipacmcfg->is_ipacm_restart)
	{
		ret = pthread_create(&netlinks_query_thread, NULL, netlink_events_query, NULL);
		if (IPACM_SUCCESS != ret)
		{
			IPACM_LOG(IPACM_LOG_ERR, "unable to create netlink thread\n");
			return ret;
		}
		IPACM_LOG(IPACM_LOG_DEBUG, "created netlink_events_query thread\n");
		if(pthread_setname_np(netlinks_query_thread, "netlinks_query_thread") != 0)
		{
			IPACM_LOG(IPACM_LOG_ERR, "unable to set thread name\n");
		}
	}
	/* Create Conntrack listener threads here to support on-demand PDNs connections before WAN is up */
	CtList->CreateConnTrackThreads();

	pthread_join(cmd_queue_thread, NULL);
	pthread_join(netlink_thread, NULL);
	pthread_join(monitor_thread, NULL);
	pthread_join(ipa_driver_thread, NULL);
	if(IPACM_Iface::ipacmcfg->is_ipacm_restart)
		pthread_join(netlinks_query_thread, NULL);

	return IPACM_SUCCESS;
}

/*===========================================================================
		FUNCTION  ipa_is_ipacm_running
===========================================================================*/
/*!
@brief
  Determine whether there's already an IPACM process running, if so, terminate
  the current one

@return
	None

@note

- Dependencies
		- None

- Side Effects
		- None
*/
/*=========================================================================*/

void ipa_is_ipacm_running(void) {

	int fd;
	struct flock lock;
	int retval;

	fd = open(IPACM_PID_FILE, O_RDWR | O_CREAT, 0600);
	if ( fd <= 0 )
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to open %s, error is %d - %s\n",
				 IPACM_PID_FILE, errno, strerror(errno));
		exit(0);
	}

	/*
	 * Getting an exclusive Write lock on the file, if it fails,
	 * it means that another instance of IPACM is running and it
	 * got the lock before us.
	 */
	memset(&lock, 0, sizeof(lock));
	lock.l_type = F_WRLCK;
	retval = fcntl(fd, F_SETLK, &lock);

	if (retval != 0)
	{
		retval = fcntl(fd, F_GETLK, &lock);
		if (retval == 0)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Unable to get lock on file %s (my PID %d), PID %d already has it\n",
					 IPACM_PID_FILE, getpid(), lock.l_pid);
			close(fd);
			exit(0);
		}
	}
	else
	{
		char pid_buf[16];
		int pid_len;
		pid_t old_pid = 0;

		pid_len = read(fd, pid_buf, sizeof(pid_buf) - 1);
		if (pid_len > 0)
		{
			pid_buf[pid_len] = '\0';
			old_pid = atoi(pid_buf);
			if (old_pid != 0 && old_pid != getpid())
			{
				IPACM_Iface::ipacmcfg->is_ipacm_restart = true;
				IPACM_LOG(IPACM_LOG_DEBUG, "IPACM is restarted. Old PID: %d, New PID: %d\n", old_pid, getpid());
			}
		}

		if (lseek(fd, 0, SEEK_SET) < 0)
		{
			IPACM_LOG(IPACM_LOG_ERR, "lseek failed on pid file");
		}

		if (ftruncate(fd, 0) < 0)
		{
			IPACM_LOG(IPACM_LOG_ERR, "ftruncate failed on pid file");
		}

		pid_len = snprintf(pid_buf, sizeof(pid_buf), "%d\n", getpid());
		if (pid_len > 0 && write(fd, pid_buf, pid_len) != pid_len)
		{
			IPACM_LOG(IPACM_LOG_ERR, "write failed on pid file");
		}
		IPACM_LOG(IPACM_LOG_ERR, "PID %d is IPACM main process\n", getpid());
	}

	return;
}

/*===========================================================================
		FUNCTION  ipa_get_if_index
===========================================================================*/
/*!
@brief
  get ipa interface index by given the interface name

@return
	IPACM_SUCCESS or IPA_FALUIRE

@note

- Dependencies
		- None

- Side Effects
		- None
*/
/*=========================================================================*/
int ipa_get_if_index
(
	 char *if_name,
	 int *if_index
	 )
{
	int fd;
	struct ifreq ifr;

	if ((fd = socket(AF_INET, SOCK_DGRAM, 0)) < 0)
	{
		perror("get interface index socket create failed");
		IPACM_LOG(IPACM_LOG_ERR, "get interface index socket create failed");
		return IPACM_FAILURE;
	}

	memset(&ifr, 0, sizeof(struct ifreq));

	(void)strlcpy(ifr.ifr_name, if_name, sizeof(ifr.ifr_name));

	if (ioctl(fd, SIOCGIFINDEX, &ifr) < 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "call_ioctl_on_dev: ioctl failed: can't find device %s",if_name);
		*if_index = -1;
		close(fd);
		return IPACM_FAILURE;
	}

	*if_index = ifr.ifr_ifindex;
	close(fd);
	return IPACM_SUCCESS;
}

#ifdef FEATURE_IPACM_RESTART
int ipa_reset()
{
	int fd = -1;

	if ((fd = open(IPA_DRIVER, O_RDWR)) < 0)
	{IPACM_LOG(IPACM_LOG_ERR,"Failed opening %s.\n", IPA_DEVICE_NAME);
		return IPACM_FAILURE;
	}

	if (ioctl(fd, IPA_IOC_CLEANUP) < 0)
	{
		IPACM_LOG(IPACM_LOG_ERR,"IOCTL IPA_IOC_CLEANUP call failed: %s \n",
			strerror(errno));
	}
	IPACM_Config* config = IPACM_Config::GetInstance();
	IPACM_LOG(IPACM_LOG_DEBUG, "config->hw_fnr_stats_support %d\n",config->hw_fnr_stats_support);
	config->hw_fnr_stats_support = false;
	IPACM_LOG(IPACM_LOG_DEBUG,"send IPA_IOC_CLEANUP \n");
	close(fd);
	return IPACM_SUCCESS;
}

int ipa_query_driver_event()
{
	int fd = -1;

	if ((fd = open(IPA_DEVICE_NAME, O_RDWR)) < 0) {
		IPACM_LOG(IPACM_LOG_ERR, "Failed opening %s.\n", IPA_DEVICE_NAME);
		return IPACM_FAILURE;
	}

	if (ioctl(fd, IPA_IOC_QUERY_CACHED_DRIVER_MSG) < 0) {
		IPACM_LOG(IPACM_LOG_ERR, "IOCTL IPA_IOC_QUERY_CACHED_DRIVER_MSG call failed: %s \n",
			strerror(errno));
		close(fd);
		return IPACM_FAILURE;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "send IPA_IOC_QUERY_CACHED_DRIVER_MSG \n");
	close(fd);
	return IPACM_SUCCESS;
}
#endif
