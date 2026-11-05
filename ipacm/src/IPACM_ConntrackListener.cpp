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

#include <sys/ioctl.h>
#include <net/if.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <errno.h>
#include <libnetfilter_conntrack/libnetfilter_conntrack.h>
#include <libnetfilter_conntrack/libnetfilter_conntrack_tcp.h>
#include <fcntl.h>
#include <pthread.h>

#include "IPACM_ConntrackListener.h"
#include "IPACM_ConntrackClient.h"
#include "IPACM_EvtDispatcher.h"
#include "IPACM_Iface.h"
#include "IPACM_Wan.h"

void ParseCTV6Message(struct nf_conntrack *ct);
void *query_conntracks(void *arguments);

IPACM_ConntrackListener::IPACM_ConntrackListener() :
	WanUp_v6(false),
	ipv6ct_inst(Ipv6ct::GetInstance()),
	StaClntCnt_v6(0),
	nat_iface_ipv6_addr(*(new Ipv6IpAddressesCollection(MAX_IFACE_ADDRESS))),
	nonnat_iface_ipv6_addr(*(new Ipv6IpAddressesCollection(MAX_IFACE_ADDRESS))),
	sta_clnt_ipv6_addr(*(new Ipv6IpAddressesCollection(MAX_STA_CLNT_IFACES))),
	wan_ipaddr_v6(*(new Ipv6IpAddress()))
{
	 isNatThreadStart = false;
	 isCTReg = false;
	 WanUp = false;
	 ip_pass_enable_default_pdn = 0;
	 ip_pass_dummy_ip_default_pdn = 0;
	 ip_pass_skip_nat_default_pdn = 0;

	 nat_inst = NatApp::GetInstance();

	 NatIfaceCnt = 0;
	 StaClntCnt = 0;
	 pNatIfaces = NULL;
	 pConfig = IPACM_Config::GetInstance();
	 isStaMode = false;
	 memset(nat_clients, 0, sizeof(nat_clients));
	 memset(nat_clients_v6, 0, sizeof(nat_clients_v6));
	 isStaMode = false;
#ifdef FEATURE_VLAN_MPDN
	 memset(vlan_pdns, 0, sizeof(vlan_pdns));
	 memset(v6_vlan_pdns, 0, sizeof(v6_vlan_pdns));
	 num_vlan_pdns = 0;
	 num_v6_vlan_pdns = 0;
#endif
	 memset(nonnat_iface_ipv4_addr, 0, sizeof(nonnat_iface_ipv4_addr));
	 memset(sta_clnt_ipv4_addr, 0, sizeof(sta_clnt_ipv4_addr));

	 IPACM_EvtDispatcher::registr(IPA_HANDLE_WAN_UP, this);
	 IPACM_EvtDispatcher::registr(IPA_HANDLE_WAN_DOWN, this);
#ifdef FEATURE_SOCKSv5
	 IPACM_EvtDispatcher::registr(IPA_HANDLE_SOCKSv5_UP, this);
	 IPACM_EvtDispatcher::registr(IPA_HANDLE_SOCKSv5_DOWN, this);
	 IPACM_EvtDispatcher::registr(IPA_ADD_SOCKSv5_CONN, this);
	 IPACM_EvtDispatcher::registr(IPA_DEL_SOCKSv5_CONN, this);
#endif
	if (IsIpv6CTEnabled())
	{
		IPACM_EvtDispatcher::registr(IPA_HANDLE_WAN_UP_V6, this);
		IPACM_EvtDispatcher::registr(IPA_HANDLE_WAN_DOWN_V6, this);
	}

#ifdef FEATURE_VLAN_MPDN
	 IPACM_EvtDispatcher::registr(IPA_HANDLE_WAN_VLAN_PDN_UP, this);
	 IPACM_EvtDispatcher::registr(IPA_HANDLE_WAN_VLAN_PDN_DOWN, this);
#endif
	 IPACM_EvtDispatcher::registr(IPA_PROCESS_CT_MESSAGE, this);
	 IPACM_EvtDispatcher::registr(IPA_PROCESS_CT_MESSAGE_V6, this);
	 IPACM_EvtDispatcher::registr(IPA_HANDLE_LAN_WLAN_UP, this);
	 IPACM_EvtDispatcher::registr(IPA_HANDLE_LAN_WLAN_UP_V6, this);
	 IPACM_EvtDispatcher::registr(IPA_NEIGH_CLIENT_IP_ADDR_ADD_EVENT, this);
	 IPACM_EvtDispatcher::registr(IPA_NEIGH_CLIENT_IP_ADDR_DEL_EVENT, this);
	 IPACM_EvtDispatcher::registr(IPA_SWALLOW_CHANGE_EVENT, this);
#ifdef IPA_L2TP_TUNNEL_UDP
	 IPACM_EvtDispatcher::registr(IPA_HANDLE_WAN_L2TP_VLAN_DOWN, this);
#endif
	 IPACM_EvtDispatcher::registr(IPA_HANDLE_IP_PASS_PDN_INFO_UPDATE_EVENT, this);

#ifdef CT_OPT
	 p_lan2lan = IPACM_LanToLan::getLan2LanInstance();
#endif
	/*check if accounting is enabled*/
	is_acct_enabled = false;
	ReadNfConntrackAcct();
	pkt_threshld = 0;

	if (is_acct_enabled)
		pkt_threshld = GetPacketThreshhold();
}

IPACM_ConntrackListener::~IPACM_ConntrackListener()
{
	delete &nat_iface_ipv6_addr;
	delete &nonnat_iface_ipv6_addr;
	delete &sta_clnt_ipv6_addr;
	delete &wan_ipaddr_v6;
}

void IPACM_ConntrackListener::event_callback(ipa_cm_event_id evt,
						void *data)
{
	const ipacm_event_iface_up *wan_data = NULL;
	ipa_socksv5_msg *data_evt_conn = NULL;
	ipacm_event_iface_up wan_data_local;
	memset(&wan_data_local, 0, sizeof(wan_data_local));
#ifdef FEATURE_SOCKSv5
	ipa_socksv5_msg *socksv5_info = NULL;
#endif

	 if(data == NULL)
	 {
		 IPACM_LOG(IPACM_LOG_ERR, "Invalid Data\n");
		 return;
	 }

	 switch(evt)
	 {
	 case IPA_PROCESS_CT_MESSAGE:
			IPACM_LOG(IPACM_LOG_DEBUG,"Received IPA_PROCESS_CT_MESSAGE event\n");
			ProcessCTMessage(data);
			break;
#if defined(FEATURE_SOCKSv5) && defined (IPA_SOCKV5_EVENT_MAX)
	case IPA_ADD_SOCKSv5_CONN:
	{
		if (IsIpv6CTEnabled())
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_ADD_SOCKSv5_CONN event\n");
			socksv5_info = (ipa_socksv5_msg*)data;
			ProcessSocksv5Conn(socksv5_info, true);
		}
		break;
	}

	case IPA_DEL_SOCKSv5_CONN:
	{
		if (IsIpv6CTEnabled())
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_DEL_SOCKSv5_CONN event\n");
			socksv5_info = (ipa_socksv5_msg*)data;
			ProcessSocksv5Conn(socksv5_info, false);
		}
		break;
	}

#endif

	case IPA_PROCESS_CT_MESSAGE_V6:
	{
		const ipacm_ct_evt_data* evt_data = static_cast<const ipacm_ct_evt_data*>(data);
		IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_PROCESS_CT_MESSAGE_V6 event\n");
#ifdef FEATURE_IPV6_NAT
		if(IPACM_Iface::ipacmcfg->ipv6_nat_enable) {
			Ipv6NatEntry entry;

			IPACM_LOG(IPACM_LOG_DEBUG, "IPV6 nat enabled\n");
			CreateIpv6NatEntryFromCtEventData(evt_data, entry);
			ProcessCTMessage_v6(evt_data, entry);
		} else
#endif
			if (IsIpv6CTEnabled()) {
				Ipv6ctEntry entry;
                                IPACM_LOG(IPACM_LOG_DEBUG, "IPV6 CT event is Enabled\n");
				CreateIpv6ctEntryFromCtEventData(evt_data, entry);
				ProcessCTMessage_v6(evt_data, entry);
		}
#ifdef CT_OPT
			ProcessCTV6Message(data);
#endif
		break;
	}

	 case IPA_HANDLE_WAN_UP:
			IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_HANDLE_WAN_UP event\n");
#ifdef FEATURE_VLAN_MPDN
			if(IPACM_Iface::ipacmcfg->ipacm_mpdn_enable)
			{
				TriggerWANUp(data);
			} else
#endif
			if(!WanUp)
			{
				TriggerWANUp(data);
			}
			break;
#ifdef FEATURE_VLAN_MPDN
	 case IPA_HANDLE_WAN_VLAN_PDN_UP:
	 		{
				const ipacm_event_vlan_pdn* vlanup = static_cast<const ipacm_event_vlan_pdn*>(data);
				IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_HANDLE_WAN_VLAN_PDN_UP event\n");
				if(vlanup->iptype == IPA_IP_v4)
		 		{
					HandleVlanUp(data);
		 		}
				else if(vlanup->iptype == IPA_IP_v6)
				{
					HandleVlanUpV6(data);
				}
	 		}
			break;

	 case IPA_HANDLE_WAN_VLAN_PDN_DOWN:
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_HANDLE_WAN_VLAN_PDN_DOWN event\n");
				const ipacm_event_vlan_pdn* vlandown = static_cast<const ipacm_event_vlan_pdn*>(data);
				if(vlandown == NULL)
				{
					IPACM_LOG(IPACM_LOG_ERR, "Invalid vlandown data\n");
					return;
				}
				if(vlandown->iptype == IPA_IP_v4)
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_HANDLE_WAN_VLAN_PDN_DOWN event for IPv4\n");
					HandleVlanDown(data);
				}
				else if(vlandown->iptype == IPA_IP_v6)
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_HANDLE_WAN_VLAN_PDN_DOWN event for IPv6\n");
					HandleVlanDownV6(data);
				}
				else if(vlandown->iptype == IPA_IP_MAX)
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_HANDLE_WAN_VLAN_PDN_DOWN event for IPV4 and IPv6\n");
					HandleVlanDown(data);
					HandleVlanDownV6(data);
				}
			}
			break;
#endif

	 case IPA_HANDLE_IP_PASS_PDN_INFO_UPDATE_EVENT:
			IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_HANDLE_IP_PASS_PDN_INFO_UPDATE_EVENT event\n");
			HandleIPPassPDNInfoUpdate(data);
			break;

	 case IPA_HANDLE_WAN_DOWN:
			IPACM_LOG(IPACM_LOG_INFO, "Received IPA_HANDLE_WAN_DOWN event\n");
			wan_data = (ipacm_event_iface_up *)data;
			if (WanUp)
			{
				TriggerWANDown(wan_data->ipv4_addr);
			}
			break;

	case IPA_HANDLE_WAN_UP_V6:
		IPACM_LOG(IPACM_LOG_INFO, "Received IPA_HANDLE_WAN_UP_V6 event\n");
		if (!WanUp_v6)
		{
			wan_data = static_cast<const ipacm_event_iface_up*>(data);
			static_cast<Ipv6IpAddress&>(wan_ipaddr_v6).CreateFromArray(wan_data->ipv6_addr, false);
			TriggerWANUp_v6(wan_data);
		}
		break;

	case IPA_HANDLE_WAN_DOWN_V6:
		IPACM_LOG(IPACM_LOG_INFO, "Received IPA_HANDLE_WAN_DOWN_V6 event\n");
		if (WanUp_v6)
		{
			wan_data = static_cast<const ipacm_event_iface_up*>(data);
			TriggerWANDown_v6(wan_data->ipv6_addr);
		}
		break;
#ifdef FEATURE_SOCKSv5
	/* socksv5 use-case */
	case IPA_HANDLE_SOCKSv5_UP:
		/* get the instance */
		if (!ipv6ct_inst)
		{
			ipv6ct_inst = Ipv6ct::GetInstance();
		}
		/* create v6-ct table */
		data_evt_conn = (ipa_socksv5_msg*)data;
		IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_HANDLE_SOCKSv5_UP event\n");
		memset(&wan_data_local, 0, sizeof(wan_data_local));
		wan_data_local.ipv6_addr[0] = data_evt_conn->ul_in.ipv6_dst[0];
		wan_data_local.ipv6_addr[1] = data_evt_conn->ul_in.ipv6_dst[1];
		wan_data_local.ipv6_addr[2] = data_evt_conn->ul_in.ipv6_dst[2];
		wan_data_local.ipv6_addr[3] = data_evt_conn->ul_in.ipv6_dst[3];
		strlcpy(wan_data_local.ifname, IPA_IF_SOCKSv5_NAME, sizeof(wan_data_local.ifname));
		IPACM_LOG(IPACM_LOG_DEBUG, "WanUp_v6 %d\n", WanUp_v6);
		if (!WanUp_v6)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "WanUp_v6 %d\n", WanUp_v6);
			wan_data = static_cast<const ipacm_event_iface_up*>(&wan_data_local);
			static_cast<Ipv6IpAddress&>(wan_ipaddr_v6).CreateFromArray(wan_data->ipv6_addr, false);
			TriggerWANUp_v6(wan_data);
		}
		/*post IPA_HANDLE_SOCKSv5_READY */
		PostSocksv5Ready(data_evt_conn);
		break;

	case IPA_HANDLE_SOCKSv5_DOWN:
		IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_HANDLE_SOCKSv5_DOWN event\n");
		if (WanUp_v6)
		{
			wan_data = static_cast<const ipacm_event_iface_up*>(&wan_data_local);
			static_cast<Ipv6IpAddress&>(wan_ipaddr_v6).CreateFromArray(wan_data->ipv6_addr, false);
			TriggerWANDown_v6(wan_data->ipv6_addr);
		}
		break;
#endif

	/* modify TCP/UDP filters to ignore local WLAN or LAN IPv4 connections */
	case IPA_HANDLE_LAN_WLAN_UP:
			IPACM_LOG(IPACM_LOG_DEBUG, "Received event: %d with ifname: %s and address: 0x%x\n",
							 evt, ((ipacm_event_iface_up *)data)->ifname,
							 ((ipacm_event_iface_up *)data)->ipv4_addr);
			IPACM_ConntrackClient::UpdateUDPFilters(data, false);
			IPACM_ConntrackClient::UpdateTCPFilters(data, false);
			break;

	/* modify TCP/UDP filters to ignore local WLAN or LAN IPv6 connections */
	case IPA_HANDLE_LAN_WLAN_UP_V6:
#ifdef FEATURE_IPV6_NAT
		if(pConfig == NULL)
		{
			pConfig = IPACM_Config::GetInstance();
			if(pConfig == NULL)
			{
				IPACM_LOG(IPACM_LOG_ERR, "Unable to get Config instance\n");
				break;
			}
		}
		if(!pConfig->ipv6_nat_enable)
#endif
			IPACM_ConntrackClient::UpdateFilters_v6(static_cast<ipacm_event_iface_up*>(data));
		break;

	 case IPA_NEIGH_CLIENT_IP_ADDR_ADD_EVENT:
		 IPACM_LOG(IPACM_LOG_DEBUG,"Received IPA_NEIGH_CLIENT_IP_ADDR_ADD_EVENT event\n");
		 HandleNonNatIPAddr(data, true);
		 break;

	 case IPA_NEIGH_CLIENT_IP_ADDR_DEL_EVENT:
		 IPACM_LOG(IPACM_LOG_DEBUG,"Received IPA_NEIGH_CLIENT_IP_ADDR_DEL_EVENT event\n");
		 HandleNonNatIPAddr(data, false);
		 break;

	 case IPA_SWALLOW_CHANGE_EVENT:
		 IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_SWALLOW_CHANGE_EVENT event\n");
		 nat_inst->HandleSWAllowEntries();
		 ipv6ct_inst->HandleSWAllowEntries();
		 break;

#ifdef IPA_L2TP_TUNNEL_UDP
	 case IPA_HANDLE_WAN_L2TP_VLAN_DOWN:
		 IPACM_LOG(IPACM_LOG_DEBUG, "Received IPA_HANDLE_WAN_L2TP_VLAN_DOWN event\n");
		 Handlel2tpVlanDown(data);
		 break;
#endif
	 default:
			IPACM_LOG(IPACM_LOG_DEBUG,"Ignore cmd %d\n", evt);
			break;
	 }
}

void IPACM_ConntrackListener::ReadNfConntrackAcct()
{
	const char acct_proc[] = "cat /proc/sys/net/netfilter/nf_conntrack_acct";
	FILE *cmd = NULL;
	int acct = 0;
	char input_value[MAX_CMD_SIZE] = {0};

	cmd = popen(acct_proc, "r");
	if(cmd)
	{
		fgets(input_value, MAX_CMD_SIZE, cmd);
		acct = atoi(input_value);
		pclose(cmd);
		if (acct == 1)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Accounting is enabled.\n");
			is_acct_enabled = true;
		}
		else
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Accounting is not enabled.\n");
			is_acct_enabled = false;
		}
	}
}

uint32_t IPACM_ConntrackListener::GetPacketThreshhold(void)
{
	uint32_t pkt_thrshld = 0;
	FILE *cmd = NULL;
	const char pkt_thresh_proc[] = "cat /proc/sys/net/netfilter/nf_conntrack_pkt_threshold";
	char input_value[MAX_CMD_SIZE] = {0};

	cmd = popen(pkt_thresh_proc, "r");
	if(cmd)
	{
		fgets(input_value, MAX_CMD_SIZE, cmd);
		pkt_thrshld = strtoul(input_value, NULL, 0);
		IPACM_LOG(IPACM_LOG_DEBUG, "Configured packet threshold: %d\n", pkt_thrshld);
		pclose(cmd);
	}
	else
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "Packet threshold is not enabled.\n");
	}

	return pkt_thrshld;
}

int IPACM_ConntrackListener::CheckNatIface(int if_index, bool *NatIface)
{
	int fd = 0, len = 0, cnt, i;
	struct ifreq ifr;
	*NatIface = false;
	char* char_idx = NULL;
	char iface_name[IPA_IFACE_NAME_LEN] = {0};

	IPACM_LOG(IPACM_LOG_DEBUG,"Received interface index %d\n", if_index);

	if (pConfig == NULL)
	{
		pConfig = IPACM_Config::GetInstance();
		if (pConfig == NULL)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Unable to get Config instance\n");
			return IPACM_FAILURE;
		}
	}

	cnt = pConfig->GetNatIfacesCnt();
	NatIfaceCnt = cnt;
	IPACM_LOG(IPACM_LOG_DEBUG,"Total Nat ifaces: %d\n", NatIfaceCnt);
	if (pNatIfaces != NULL)
	{
		free(pNatIfaces);
		pNatIfaces = NULL;
	}

	len = (sizeof(NatIfaces) * NatIfaceCnt);
	pNatIfaces = (NatIfaces *)malloc(len);
	if (pNatIfaces == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to allocate memory for non nat ifaces\n");
		return IPACM_FAILURE;
	}

	memset(pNatIfaces, 0, len);
	if (pConfig->GetNatIfaces(NatIfaceCnt, pNatIfaces) != 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Unable to retrieve non nat ifaces\n");
		return IPACM_FAILURE;
	}

	/* Search/Configure linux interface-index and map it to IPA interface-index */
	if ((fd = socket(AF_INET, SOCK_DGRAM, 0)) < 0)
	{
		perror("get interface name socket create failed");
		IPACM_LOG(IPACM_LOG_ERR, "get interface name socket create failed\n");
		return IPACM_FAILURE;
	}

	memset(&ifr, 0, sizeof(struct ifreq));
	ifr.ifr_ifindex = if_index;
	if (ioctl(fd, SIOCGIFNAME, &ifr) < 0)
	{
		perror("call_ioctl_on_dev: ioctl failed:");
		IPACM_LOG(IPACM_LOG_ERR, "call_ioctl_on_dev: ioctl failed:\n");
		close(fd);
		return IPACM_FAILURE;
	}
	close(fd);

	for (i = 0; i < NatIfaceCnt; i++)
	{
		strlcpy(iface_name, pNatIfaces[i].iface_name, IPA_IFACE_NAME_LEN);
		char_idx =  strstr(iface_name, "_");
		if (strncmp(ifr.ifr_name,
			pNatIfaces[i].iface_name,
			sizeof(pNatIfaces[i].iface_name)) == 0)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Nat iface (%s), entry (%d), dont cache\n",
						pNatIfaces[i].iface_name, i);
			*NatIface = true;
			return IPACM_SUCCESS;
		}
		else if(char_idx)
		{
			/*condition for stitched mlo iface*/
			char_idx[0] = '\0';
			IPACM_LOG(IPACM_LOG_DEBUG, "truncated iface name %s\n", iface_name);
			if (strncmp(ifr.ifr_name,
				iface_name,
				sizeof(iface_name)) == 0)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Nat iface (%s), entry (%d), dont cache\n",
					pNatIfaces[i].iface_name, i);
				*NatIface = true;
				return IPACM_SUCCESS;
			}
		}
	}

	return IPACM_SUCCESS;
}

void IPACM_ConntrackListener::HandleNonNatIPAddr(void* inParam, bool AddOp)
{
	const ipacm_event_data_all *data = (ipacm_event_data_all *)inParam;

	switch (data->iptype)
	{
	case IPA_IP_v4:
		/* For IPv4 legacy HandleNonNatIPAddr renamed to HandleNonNatIPAddr_v4 */
		HandleNonNatIPAddr_v4(inParam, AddOp);
		break;

	case IPA_IP_v6:
	{
		if (IsIpv6CTEnabled())
		{
			Ipv6IpAddress ipv6Addr(data->ipv6_addr, false);
			HandleNonNatIPAddr_v6(ipv6Addr, data->if_index, AddOp);
		}
		break;
	}

	default:
		IPACM_LOG(IPACM_LOG_ERR, "Not supported IP type %d\n", data->iptype);
	}
}

void IPACM_ConntrackListener::HandleNonNatIPAddr_v4(
   void *inParam, bool AddOp)
{
	ipacm_event_data_all *data = (ipacm_event_data_all *)inParam;
	bool NatIface = false;
	int cnt, ret;

	if (isStaMode)
	{
		IPACM_LOG(IPACM_LOG_DEBUG,"In STA mode, don't add dummy rules for non nat ifaces\n");
		return;
	}

	if (data->ipv4_addr == 0)
	{
		IPACM_LOG(IPACM_LOG_DEBUG,"Ignoring\n");
		return;
	}

	/* Handle only non nat ifaces, NAT iface should be handle
	   separately to avoid race conditions between route/nat
	   rules add/delete operations */
	if (AddOp)
	{
		ret = CheckNatIface(data->if_index, &NatIface);
		if (!NatIface && ret == IPACM_SUCCESS)
		{
			/* Check for duplicates. */
			for (cnt = 0; cnt < MAX_IFACE_ADDRESS; cnt++)
			{
				if (nonnat_iface_ipv4_addr[cnt] == data->ipv4_addr)
				{
					/* Duplicate IP address. Ignore */
					return;
				}
			}

			/* Cache the non nat iface ip address */
			for (cnt = 0; cnt < MAX_IFACE_ADDRESS; cnt++)
			{
				if (nonnat_iface_ipv4_addr[cnt] == 0)
				{
					nonnat_iface_ipv4_addr[cnt] = data->ipv4_addr;
					IPACM_LOG(IPACM_LOG_INFO, "Add ip addr to non nat list (%d) \n", cnt);
					iptodot("with ipv4 address", nonnat_iface_ipv4_addr[cnt]);

					/* Add dummy nat rule for non nat ifaces */
					nat_inst->FlushTempEntries(data->ipv4_addr, true, true);
					return;
				}
			}
		}
	}
	else
	{
		/* for delete operation */
		for (cnt = 0; cnt < MAX_IFACE_ADDRESS; cnt++)
		{
			if (nonnat_iface_ipv4_addr[cnt] == data->ipv4_addr)
			{
				IPACM_LOG(IPACM_LOG_DEBUG,"Reseting ct filters, entry (%d) \n", cnt);
				iptodot("with ipv4 address", nonnat_iface_ipv4_addr[cnt]);
				nonnat_iface_ipv4_addr[cnt] = 0;
				nat_inst->FlushTempEntries(data->ipv4_addr, false);
				nat_inst->DelEntriesOnClntDiscon(data->ipv4_addr);
				return;
			}
		}

	}

	return;
}

void IPACM_ConntrackListener::HandleNonNatIPAddr_v6(const IpAddress& ip, int if_index, bool AddOp)
{
	if (isStaMode)
	{
		IPACM_LOG(IPACM_LOG_DEBUG,"In STA mode, don't add dummy rules for non nat ifaces\n");
		return;
	}

	ip.DebugDump("Handle nonnat interface with following address\n");

	/*
	 * Handle only non NAT intefraces, NAT interfaces should be handle separately to avoid race conditions between
	 * route/NAT rules add/delete operations
	 */
	if (AddOp)
	{
		bool NatIface = false;
		int ret = CheckNatIface(if_index, &NatIface);
		if (NatIface || ret != IPACM_SUCCESS)
		{
			return;
		}

		if (nonnat_iface_ipv6_addr.Find(ip) != NULL)
		{
			IPACM_LOG(IPACM_LOG_WARN, "IP duplication. Ignore\n");
			return;
		}

		IpAddress* entry = nonnat_iface_ipv6_addr.GetFirstEmpty();
		if (entry == NULL)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Unable to add, reached maximum nonnat_interfaces\n");
			return;
		}

		*entry = ip;

		/* Add dummy NAT rule for non NAT interfaces */
		ipv6ct_inst->FlushTempEntries(ip, true, true, false);

		IPACM_LOG(IPACM_LOG_DEBUG, "Successfully added nonnat interface\n");
	}
	else
	{
		/* for delete operation */
		IpAddress* entry = nonnat_iface_ipv6_addr.Find(ip);
		if (entry == NULL)
		{
			IPACM_LOG(IPACM_LOG_WARN, "The interface is not in nonnat interfaces\n");
			return;
		}

		entry->Clear();
		ipv6ct_inst->FlushTempEntries(ip, false, true, false);
		ipv6ct_inst->DelEntriesOnClntDiscon(ip);
		IPACM_LOG(IPACM_LOG_DEBUG, "Successfully deleted nonnat interface\n");
	}
}

void IPACM_ConntrackListener::HandleNeighIpAddrAddEvt(
   ipacm_event_data_all *data)
{
	bool NatIface = false;
	int i, ret;
	pthread_t query_ct_thread = 0;
	struct query_nl_conntrack *query_nl_ct = NULL;
	void* exit_status;

	ret = CheckNatIface(data->if_index, &NatIface);
	if (NatIface && ret == IPACM_SUCCESS)
	{
		for (i = 0; i < MAX_IFACE_ADDRESS; i++)
		{
			/* check if duplicate NAT ip */
			if (nat_clients[i].nat_iface_ipv4_addr == data->ipv4_addr)
				break;

			/* Cache the new nat iface address */
			if (nat_clients[i].nat_iface_ipv4_addr == 0)
			{
				nat_clients[i].nat_iface_ipv4_addr = data->ipv4_addr;
#ifdef FEATURE_VLAN_MPDN
				if (pConfig == NULL)
				{
					pConfig = IPACM_Config::GetInstance();
					if (pConfig == NULL)
					{
						IPACM_LOG(IPACM_LOG_ERR, "Unable to get Config instance\n");
						return;
					}
				}

				if(pConfig->get_vlan_id(data->iface_name, &nat_clients[i].vlan_id) == IPACM_SUCCESS)
				{
					nat_clients[i].is_vlan_client = true;
					IPACM_LOG(IPACM_LOG_INFO, "client %d: vlan iface %s has vlan id %d \n", i, data->iface_name, nat_clients[i].vlan_id);
					iptodot("and ip data->ipv4_addr", data->ipv4_addr);
				}
				else
				{
					nat_clients[i].is_vlan_client = false;
					nat_clients[i].vlan_id = 0;
					IPACM_LOG(IPACM_LOG_INFO, "client %d: iface %s is not a vlan iface\n", i, data->iface_name);
				}
#endif
				IPACM_LOG(IPACM_LOG_DEBUG, "for iface %s: \n", data->iface_name);
				iptodot("Nating connections of iface addr: ", nat_clients[i].nat_iface_ipv4_addr);
				break;
			}
		}

		/* Add the cached temp entries to NAT table */
		if(i != MAX_IFACE_ADDRESS)
		{
			nat_inst->ResetPwrSaveIf(data->ipv4_addr);
#ifdef FEATURE_VLAN_MPDN
			uint32_t public_ip;
			bool entry_exists;
			int pdn_idx, vlan_idx;

			IPACM_LOG(IPACM_LOG_DEBUG, "client %d is_vlan_client %d\n", i, nat_clients[i].is_vlan_client);
			if (nat_clients[i].is_vlan_client)
			{
				IPACM_LOG(IPACM_LOG_DEBUG,"handling VLAN clients temp entries\n");
				iptodot("vlan client ip", data->ipv4_addr);

				nat_inst->FlushAndCacheVlanTempEntries(data->ipv4_addr, &entry_exists, &public_ip);
				if(entry_exists)
				{
					for(pdn_idx = 0; pdn_idx < IPA_MAX_NUM_HW_PDNS; pdn_idx++)
					{
						/* check if we already got vlan_pdn_up event for this ip */
						if(vlan_pdns[pdn_idx].public_ip == public_ip)
						{
							for(vlan_idx = 0; vlan_idx < IPA_MAX_NUM_HW_PDNS; vlan_idx++)
							{
								if(nat_clients[i].vlan_id == vlan_pdns[pdn_idx].associated_VIDs[vlan_idx])
								{
									IPACM_LOG(IPACM_LOG_INFO, "vlan pdn already up for \n");
									iptodot("ip", public_ip);
									return;
								}
							}
						}
					}

					if((pdn_idx >= IPA_MAX_NUM_HW_PDNS) && (num_vlan_pdns >= IPA_MAX_NUM_HW_PDNS))
					{
						iptodot("vlan client ip", data->ipv4_addr);
						iptodot("pdn ip", public_ip);
						IPACM_LOG(IPACM_LOG_INFO, "can't add more PDN, already got max \n");
						return;
					}

					ipacm_cmd_q_data evt_data;
					ipacm_event_route_vlan *vlan_data;

					evt_data.event = IPA_ROUTE_ADD_VLAN_PDN_EVENT;
					vlan_data = (ipacm_event_route_vlan *)malloc(sizeof(ipacm_event_route_vlan));
					if(!vlan_data)
					{
						IPACM_LOG(IPACM_LOG_ERR, "couldn't allocate memory for new vlan pdn event\n");
						return;
					}
					memset(vlan_data, 0, sizeof(ipacm_event_route_vlan));
					vlan_data->iptype = IPA_IP_v4;
					vlan_data->VlanID = nat_clients[i].vlan_id;
					vlan_data->wan_ipv4_addr = public_ip;
					if (IPACM_Wan::is_xlat_by_ipv4(public_ip)){
						vlan_data->iptype = IPA_IP_MAX;
						vlan_data->wan_ipv6_prefix[0]=IPA_DUMMY_PREFIX;
					}
					evt_data.evt_data = vlan_data;
					IPACM_LOG(IPACM_LOG_INFO, "sending IPA_ROUTE_ADD_VLAN_PDN_EVENT vlan id %d, iptype %d,\n",
						vlan_data->VlanID,
						vlan_data->iptype);
					iptodot("pdn ip", public_ip);

					IPACM_EvtDispatcher::PostEvt(&evt_data);
				}
			}
			else
#endif
			{
				IPACM_LOG(IPACM_LOG_DEBUG,"Flushing temp entries client %d\n", i);
				iptodot("client ip", data->ipv4_addr);
				nat_inst->FlushTempEntries(data->ipv4_addr, true);
			}
			auto it = std::find(pConfig->queried_v4_list.begin(), pConfig->queried_v4_list.end(), data->ipv4_addr);
			if (it != pConfig->queried_v4_list.end())
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Starting query thread for IPV4: 0x%x\n", data->ipv4_addr);
				start_query_conntrack_thread(IPA_IP_v4, &data->ipv4_addr);
				pConfig->queried_v4_list.erase(it);
			}
		}
	}
	return;
}

void IPACM_ConntrackListener::HandleIPPassPDNInfoUpdate(void *in_param)
{
	pthread_t query_ct_ippass_thread = 0;
	struct query_nl_conntrack *query_nl_ct = NULL;
	void* exit_status;
	ipacm_event_vlan_pdn *pdn_data = (ipacm_event_vlan_pdn *)in_param;
	int ret = 0;

	IPACM_LOG(IPACM_LOG_DEBUG, "Recevied below information after VLAN PDN up,\n");
	IPACM_LOG(IPACM_LOG_DEBUG, "PDN IP 0x%x\n", pdn_data->ipv4_addr);
	IPACM_LOG(IPACM_LOG_DEBUG, "ip_passthrough: %d, ip_pass_dummy_ip:0x%x, ip_pass_skip_nat %d\n",
		pdn_data->ip_pass_enable,
		pdn_data->ip_pass_dummy_ip,
		pdn_data->ip_pass_skip_nat);

	if(nat_inst == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, " no nat_inst\n");
		return;
	}

#ifdef FEATURE_VLAN_MPDN
	if(IPACM_Iface::ipacmcfg->ipacm_mpdn_enable)
	{
		for(int i = 0; i < IPA_MAX_NUM_HW_PDNS; i++)
		{
			if(vlan_pdns[i].public_ip == pdn_data->ipv4_addr)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Updating pdn entry in %d\n", i);
				vlan_pdns[i].ip_pass_dummy_ip = pdn_data->ip_pass_dummy_ip;
				vlan_pdns[i].ip_pass_enable = pdn_data->ip_pass_enable;
				vlan_pdns[i].ip_pass_skip_nat = pdn_data->ip_pass_skip_nat;
				if (pdn_data->ip_pass_enable && !pdn_data->ip_pass_skip_nat)
					nat_inst->DelDummyNatEntries(vlan_pdns[i].public_ip);
				return;
			}
		}
	}
#endif
	if(WanUp && !isStaMode)
	{
		if(pdn_data->ipv4_addr == wan_ipaddr)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Updating default pdn info, ip_pass_enable_default_pdn %d\n", ip_pass_enable_default_pdn);
			ip_pass_dummy_ip_default_pdn = pdn_data->ip_pass_dummy_ip;
			ip_pass_enable_default_pdn = pdn_data->ip_pass_enable;
			ip_pass_skip_nat_default_pdn = pdn_data->ip_pass_skip_nat;
			if (pdn_data->ip_pass_enable && !pdn_data->ip_pass_skip_nat)
			{
				nat_inst->DelDummyNatEntries(wan_ipaddr);
				auto it = std::find(pConfig->queried_v4_list.begin(), pConfig->queried_v4_list.end(), pdn_data->ipv4_addr);
				if (it != pConfig->queried_v4_list.end())
				{
					start_query_conntrack_thread(IPA_IP_v4, &pdn_data->ipv4_addr);
					pConfig->queried_v4_list.erase(it);
				}
			}
		}
	}
	return;
}

void IPACM_ConntrackListener::HandleNeighIpAddrAddEvt_v6(ipacm_event_data_all *data)
{
	const IpAddress& ip = Ipv6IpAddress(data->ipv6_addr, false);
	int i = 0, ret = 0;
	void* exit_status;
	bool is_entry_present = false;
	pthread_t query_ct_ipv6_thread = 0;
	struct query_nl_conntrack *query_nl_ct = NULL;
	ipacm_cmd_q_data evt_data;
	ipacm_event_route_vlan *data_vlan;

	if (!IsIpv6CTEnabled() || !ip.Valid())
	{
		IPACM_LOG(IPACM_LOG_DEBUG,"Ignoring\n");
		return;
	}

	ip.DebugDump("Add NAT interface with following address\n");

	bool NatIface = false;
	ret = CheckNatIface(data->if_index, &NatIface);

	if (!NatIface || ret != IPACM_SUCCESS)
	{
		return;
	}

	if (NatIface && ret == IPACM_SUCCESS)
	{
		for (i = 0; i < MAX_IFACE_ADDRESS; i++)
		{

			IPACM_LOG(IPACM_LOG_DEBUG, "Received IPv6 address: 0x%08x%08x%08x%08x current IPv6 address: 0x%08x%08x%08x%08x i: %d\n",
				data->ipv6_addr[0], data->ipv6_addr[1], data->ipv6_addr[2], data->ipv6_addr[3],nat_clients_v6[i].nat_iface_ipv6_addr[0],
				nat_clients_v6[i].nat_iface_ipv6_addr[1],nat_clients_v6[i].nat_iface_ipv6_addr[2],nat_clients_v6[i].nat_iface_ipv6_addr[3],i);

			/* check if duplicate NAT ip */
			if (nat_clients_v6[i].nat_iface_ipv6_addr[0] == data->ipv6_addr[0] && nat_clients_v6[i].nat_iface_ipv6_addr[1] == data->ipv6_addr[1]
				&& nat_clients_v6[i].nat_iface_ipv6_addr[2] == data->ipv6_addr[2] && nat_clients_v6[i].nat_iface_ipv6_addr[3] == data->ipv6_addr[3])
				break;

			/* Cache the new nat iface address */
			if (nat_clients_v6[i].nat_iface_ipv6_addr[0] == 0 && nat_clients_v6[i].nat_iface_ipv6_addr[1] == 0
				&& nat_clients_v6[i].nat_iface_ipv6_addr[2] == 0 && nat_clients_v6[i].nat_iface_ipv6_addr[3] == 0)
			{
				memcpy(nat_clients_v6[i].nat_iface_ipv6_addr,data->ipv6_addr,sizeof(data->ipv6_addr));
#ifdef FEATURE_VLAN_MPDN
				if (pConfig == NULL)
				{
					pConfig = IPACM_Config::GetInstance();
					if (pConfig == NULL)
					{
						IPACM_LOG(IPACM_LOG_ERR, "Unable to get Config instance\n");
						return;
					}
				}

				if(pConfig->get_vlan_id(data->iface_name, &nat_clients_v6[i].vlan_id) == IPACM_SUCCESS)
				{
					nat_clients_v6[i].is_vlan_client = true;
					IPACM_LOG(IPACM_LOG_DEBUG, "client %d: vlan iface %s has vlan id %d \n", i, data->iface_name, nat_clients_v6[i].vlan_id);
				}
				else
				{
					nat_clients_v6[i].is_vlan_client = false;
					nat_clients_v6[i].vlan_id = 0;
					IPACM_LOG(IPACM_LOG_DEBUG, "client %d: iface %s is not a vlan iface\n", i, data->iface_name);
				}
#endif
				IPACM_LOG(IPACM_LOG_DEBUG, "for iface %s: \n", data->iface_name);
				//iptodot("Nating connections of iface addr: ", nat_clients_v6[i].nat_iface_ipv6_addr);
				break;
			}
		}

		/* Add the cached temp entries to NAT table */
		if(i != MAX_IFACE_ADDRESS)
		{
#ifdef FEATURE_VLAN_MPDN

			IPACM_LOG(IPACM_LOG_DEBUG, " Received IPv6 address: 0x%08x%08x%08x%08x current IPv6 address: 0x%08x%08x%08x%08x i: %d\n",
				data->ipv6_addr[0], data->ipv6_addr[1], data->ipv6_addr[2], data->ipv6_addr[3],nat_clients_v6[i].nat_iface_ipv6_addr[0],
				nat_clients_v6[i].nat_iface_ipv6_addr[1],nat_clients_v6[i].nat_iface_ipv6_addr[2],nat_clients_v6[i].nat_iface_ipv6_addr[3],i);
			IPACM_LOG(IPACM_LOG_DEBUG, "client %d is_vlan_client %d\n", i, nat_clients_v6[i].is_vlan_client);
			if (nat_clients_v6[i].is_vlan_client)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "handling VLAN clients temp entries\n");

				if (nat_iface_ipv6_addr.Find(ip) == NULL)
				{
					IpAddress* entry = nat_iface_ipv6_addr.GetFirstEmpty();
					if (entry == NULL)
					{
						IPACM_LOG(IPACM_LOG_ERR, "Unable to add, reached maximum nat_interfaces\n");
						return;
					}

					*entry = ip;
				}

				ipv6ct_inst->ResetPwrSaveIf(ip);

				ipv6ct_inst->FlushAndCacheVlanTempEntries_v6(data->ipv6_addr,true, false, false, &is_entry_present);
				if(is_entry_present)
				{
					evt_data.event = IPA_ROUTE_ADD_VLAN_PDN_EVENT;
					data_vlan = (ipacm_event_route_vlan *)calloc(1, sizeof(ipacm_event_route_vlan));
					if(!data_vlan)
					{
						IPACM_LOG(IPACM_LOG_ERR, "couldn't allocate memory for new vlan pdn event\n");
						return;
					}
					data_vlan->iptype = IPA_IP_v6;
					data_vlan->VlanID = data->vlanID;
					data_vlan->wan_ipv6_prefix[0] =data->ipv6_addr[0];
					data_vlan->wan_ipv6_prefix[1] =data->ipv6_addr[1];
					IPACM_LOG(IPACM_LOG_DEBUG, "Sending IPv6 address: msb 0x%08x lsb 0x%08x\n",
						data_vlan->wan_ipv6_prefix[0], data_vlan->wan_ipv6_prefix[1]);
					evt_data.evt_data = data_vlan;
					IPACM_LOG(IPACM_LOG_DEBUG, "sending IPA_ROUTE_ADD_VLAN_PDN_EVENT vlan id %d, iptype %d,\n",
						data_vlan->VlanID,
						data_vlan->iptype);
					IPACM_EvtDispatcher::PostEvt(&evt_data);
				}
			}
			else
#endif
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Flushing temp entries client %d\n", i);
				if (nat_iface_ipv6_addr.Find(ip) == NULL)
				{
					IpAddress* entry = nat_iface_ipv6_addr.GetFirstEmpty();
					if (entry == NULL)
					{
						IPACM_LOG(IPACM_LOG_ERR, "Unable to add, reached maximum nat_interfaces\n");
						return;
					}

					*entry = ip;
				}

				ipv6ct_inst->ResetPwrSaveIf(ip);
				ipv6ct_inst->FlushTempEntries(ip, true, false, false);
			}
			std::array<uint32_t, 4> ipv6_addr_arr = {data->ipv6_addr[0], data->ipv6_addr[1], data->ipv6_addr[2], data->ipv6_addr[3]};
			auto it = std::find(pConfig->queried_v6_list.begin(), pConfig->queried_v6_list.end(), ipv6_addr_arr);
			if (it != pConfig->queried_v6_list.end())
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Starting query thread for IPV6 addrss:0x%x:%x:%x:%x\n",
						data->ipv6_addr[0], data->ipv6_addr[1],
						data->ipv6_addr[2], data->ipv6_addr[3]);
				start_query_conntrack_thread(IPA_IP_v6, data->ipv6_addr);
				pConfig->queried_v6_list.erase(it);
			}
		}
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "Successfully added NAT interface\n");
}

#ifdef FEATURE_VLAN_MPDN
bool IPACM_ConntrackListener::IsVlanIPv4(uint32_t ipv4_address, uint16_t *VlanId)
{
	iptodot("checking ipv4_address", ipv4_address);

	for(int i = 0; i < MAX_IFACE_ADDRESS; i++)
	{
		if(nat_clients[i].nat_iface_ipv4_addr == ipv4_address)
		{
			if(nat_clients[i].is_vlan_client)
			{
				IPACM_LOG(IPACM_LOG_INFO, "ipv4 address belong to vlan iface with id %d\n", nat_clients[i].vlan_id);
				*VlanId = nat_clients[i].vlan_id;
				return true;
			}
			else
			{
				IPACM_LOG(IPACM_LOG_INFO, "not vlan v4 address\n");
				return false;
			}
			return false;
		}
	}
	IPACM_LOG(IPACM_LOG_DEBUG, "couldn't match IP\n");
	return false;
}

bool IPACM_ConntrackListener::IsVlanIPv6(const Ipv6IpAddress& ip, uint16_t *VlanId)
{
	IPACM_LOG(IPACM_LOG_DEBUG, "Checking ipv6_address 0x%08x:%08x:%08x:%08x\n", ip.GetMsb() >> 32,
		ip.GetMsb() & 0x00000000FFFFFFFF,
		ip.GetLsb() >> 32, ip.GetLsb() & 0x00000000FFFFFFFF);

	for(int i = 0; i < MAX_IFACE_ADDRESS; i++)
	{

		if(nat_clients_v6[i].nat_iface_ipv6_addr[0] ==
			(uint32_t)((ip.GetMsb() >> 32)& 0x00000000FFFFFFFF) &&
			nat_clients_v6[i].nat_iface_ipv6_addr[1] ==
			(uint32_t)(ip.GetMsb() & 0x00000000FFFFFFFF) &&
			nat_clients_v6[i].nat_iface_ipv6_addr[2] ==
			(uint32_t)((ip.GetLsb() >> 32)& 0x00000000FFFFFFFF) &&
			nat_clients_v6[i].nat_iface_ipv6_addr[3] ==
			(uint32_t)(ip.GetLsb() & 0x00000000FFFFFFFF))
		{
			if(nat_clients_v6[i].is_vlan_client)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "ipv6 address belong to vlan iface with id %d\n",
					nat_clients_v6[i].vlan_id);
				*VlanId = nat_clients_v6[i].vlan_id;
				return true;
			}
			else
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "not vlan v6 address\n");
				return false;
			}
		}
	}
	IPACM_LOG(IPACM_LOG_DEBUG, "couldn't match IP\n");
	return false;
}
#endif

void IPACM_ConntrackListener::HandleNeighIpAddrDelEvt(
   uint32_t ipv4_addr)
{
	int cnt;

	if(ipv4_addr == 0)
	{
		IPACM_LOG(IPACM_LOG_DEBUG,"Ignoring\n");
		return;
	}

	iptodot("HandleNeighIpAddrDelEvt(): Received ip addr", ipv4_addr);
	for(cnt = 0; cnt<MAX_IFACE_ADDRESS; cnt++)
	{
		if (nat_clients[cnt].nat_iface_ipv4_addr == ipv4_addr)
		{
			IPACM_LOG(IPACM_LOG_INFO, "Reseting ct nat iface, entry (%d) \n", cnt);
			iptodot("with ipv4 address", nat_clients[cnt].nat_iface_ipv4_addr);
			nat_clients[cnt].nat_iface_ipv4_addr = 0;
#ifdef FEATURE_VLAN_MPDN
			nat_clients[cnt].is_vlan_client = false;
			nat_clients[cnt].vlan_id = 0;
#endif
			nat_inst->FlushTempEntries(ipv4_addr, false);
			nat_inst->DelEntriesOnClntDiscon(ipv4_addr);
		}
	}

	return;
}

void IPACM_ConntrackListener::HandleNeighIpAddrDelEvt_v6(const Ipv6IpAddress& ip)
{

	if (!IsIpv6CTEnabled() || !ip.Valid())
	{
		IPACM_LOG(IPACM_LOG_DEBUG,"Ignoring\n");
		return;
	}

	int cnt;

	for(cnt = 0; cnt<MAX_IFACE_ADDRESS; cnt++)
	{
		if (Ipv6IpAddress(nat_clients_v6[cnt].nat_iface_ipv6_addr, false) == ip)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Reseting ct nat iface, entry (%d) \n", cnt);
			nat_clients_v6[cnt].nat_iface_ipv6_addr[0] = 0;
			nat_clients_v6[cnt].nat_iface_ipv6_addr[1] = 0;
			nat_clients_v6[cnt].nat_iface_ipv6_addr[2] = 0;
			nat_clients_v6[cnt].nat_iface_ipv6_addr[3] = 0;
#ifdef FEATURE_VLAN_MPDN
			nat_clients_v6[cnt].is_vlan_client = false;
			nat_clients_v6[cnt].vlan_id = 0;
#endif
		}
	}

	ip.DebugDump("Delete NAT interface with following address\n");

	IpAddress* entry = nat_iface_ipv6_addr.Find(ip);
	if (entry == NULL)
	{
		IPACM_LOG(IPACM_LOG_WARN, "The interface is not NAT interface\n");
		return;
	}

	entry->Clear();
	ipv6ct_inst->FlushTempEntries(ip, false, false, false);
	ipv6ct_inst->DelEntriesOnClntDiscon(ip);

	IPACM_LOG(IPACM_LOG_INFO, "Successfully deleted NAT interface\n");
}

#ifdef IPA_L2TP_TUNNEL_UDP
void IPACM_ConntrackListener::Handlel2tpVlanDown(void *in_param)
{
	ipacm_event_route_vlan *vlandown_data = (ipacm_event_route_vlan *)in_param;
	uint16_t vlan_id = vlandown_data->VlanID;

	for(int i = 0; i < IPA_MAX_NUM_HW_PDNS; i++)
	{
		if(vlan_pdns[i].public_ip != 0)
		{
			for(int j = 0; j < vlan_pdns[i].VID_cnt; j ++)
			{
				if (vlan_id == vlan_pdns[i].associated_VIDs[j])
				{
					vlan_pdns[i].associated_VIDs[j] = 0;
					vlan_pdns[i].VID_cnt--;
					break;
				}
			}
		}
	}
	IPACM_LOG(IPACM_LOG_DEBUG, "Successfully removed entry for vlan id %d\n", vlan_id);
}
#endif
#ifdef FEATURE_VLAN_MPDN

void IPACM_ConntrackListener::HandleVlanUpV6(void *in_param)
{
	ipacm_event_vlan_pdn *vlanup_data;

	if(in_param == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "In Parameters Invalid!\n");
		return;
	}
	vlanup_data = (ipacm_event_vlan_pdn *)in_param;
	IPACM_LOG(IPACM_LOG_DEBUG, "Received below information during VLAN PDN up,\n");
	IPACM_LOG(IPACM_LOG_DEBUG, "IPType: %d, vlan_id:%d, mux id %d\n",
		vlanup_data->iptype,
		vlanup_data->VlanID,
		vlanup_data->mux_id);

	if(ipv6ct_inst == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, " no ipv6ct_inst\n");
		return;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "ipv6 prefix for new PDN 0x%08x:%08x\n", vlanup_data->ipv6_prefix[0], vlanup_data->ipv6_prefix[1]);

	if(!vlanup_data->ipv6_prefix[0] || !vlanup_data->ipv6_prefix[1])
	{
		IPACM_LOG(IPACM_LOG_ERR, "ipv6 address is invalid, iptype %d\n", vlanup_data->iptype);
		return;
	}

	if(ipv6ct_inst->AddTable(vlanup_data->ipv6_prefix))
	{
		IPACM_LOG(IPACM_LOG_ERR, "failed adding CT table\n");
	}
	else
	{
		/* Create VLAN PDN cache */
		for(int i = 0; i < IPA_MAX_NUM_HW_PDNS; i++)
		{
			if((v6_vlan_pdns[i].ipv6_prefix[0] == vlanup_data->ipv6_prefix[0]) &&
				(v6_vlan_pdns[i].ipv6_prefix[1] == vlanup_data->ipv6_prefix[1]))
			{
				int available_idx = -1;
				for(int j = 0; j < IPA_MAX_NUM_SW_PDNS; j ++)
				{
					if (vlanup_data->VlanID == v6_vlan_pdns[i].associated_VIDs[j])
					{
						IPACM_LOG(IPACM_LOG_DEBUG, "found existing ipv6 PDN entry in %d, with vlan %d\n", i, vlanup_data->VlanID);
						return;
					}
					else if((v6_vlan_pdns[i].associated_VIDs[j] == 0) && (available_idx == -1))
					{
						available_idx = j;
					}
				}
				if(available_idx != -1)
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "found existing ipv6 PDN entry in %d, but got new VLAN id. Adding vlan %d at idx %d\n",
						i, vlanup_data->VlanID, available_idx);
					v6_vlan_pdns[i].associated_VIDs[available_idx] = vlanup_data->VlanID;
					v6_vlan_pdns[i].VID_cnt++;
					return;
				}
				IPACM_LOG(IPACM_LOG_ERR, "No free VID slot in existing V6 PDN slot %d\n", i);
				return;
			}
		}

		if(num_v6_vlan_pdns >= IPA_MAX_NUM_HW_PDNS)
		{
			IPACM_LOG(IPACM_LOG_ERR, "MAX PDN Exceeded!\n");
			return;
		}

		for(int i = 0; i < IPA_MAX_NUM_HW_PDNS; i++)
		{
			if((v6_vlan_pdns[i].ipv6_prefix[0] == 0) && (v6_vlan_pdns[i].ipv6_prefix[1] == 0))
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "found empty ipv6 PDN entry in %d num_vlan_pdns %d\n", i, num_v6_vlan_pdns);
				v6_vlan_pdns[i].ipv6_prefix[0] = vlanup_data->ipv6_prefix[0];
				v6_vlan_pdns[i].ipv6_prefix[1] = vlanup_data->ipv6_prefix[1];
				v6_vlan_pdns[i].associated_VIDs[v6_vlan_pdns[i].VID_cnt] = vlanup_data->VlanID;
				v6_vlan_pdns[i].VID_cnt++;
				num_v6_vlan_pdns++;
				break;
			}
		}

		/* Create NAT thread if not already created. */
		if(!isNatThreadStart)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "creating nat threads\n");
			CreateNatThreads();
		}
	}
}

void IPACM_ConntrackListener::HandleVlanUp(void *in_param)
{
	ipacm_event_vlan_pdn *vlanup_data = (ipacm_event_vlan_pdn *)in_param;
	int available_idx = -1;;

	IPACM_LOG(IPACM_LOG_DEBUG, "Received below information during VLAN PDN up,\n");
	IPACM_LOG(IPACM_LOG_DEBUG, "IPType: %d, vlan_id:%d, mux id %d\n",
		vlanup_data->iptype,
		vlanup_data->VlanID,
		vlanup_data->mux_id);
	IPACM_LOG(IPACM_LOG_DEBUG, "ip_passthrough: %d, ip_pass_dummy_ip:0x%x, ip_pass_skip_nat %d\n",
		vlanup_data->ip_pass_enable,
		vlanup_data->ip_pass_dummy_ip,
		vlanup_data->ip_pass_skip_nat);
	if(nat_inst == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, " no nat_inst\n");
		return;
	}

	/* we exceeded max num pdns */
	if(num_vlan_pdns >= IPA_MAX_NUM_HW_PDNS)
		return;

	IPACM_LOG(IPACM_LOG_DEBUG, "ipv4 address for new PDN 0x%X\n", vlanup_data->ipv4_addr);
	if(!vlanup_data->ipv4_addr)
	{
		IPACM_LOG(IPACM_LOG_ERR, "ipv4 address is invalid, iptype %d\n", vlanup_data->iptype);
		return;
	}

	if(vlanup_data->mux_id == 0)
	{
		if(nat_inst->AddPdn(vlanup_data->ipv4_addr, vlanup_data->mux_id, true))
		{
			IPACM_LOG(IPACM_LOG_ERR, "failed adding pdn, num_vlan_pdns %d\n", num_vlan_pdns);
		}
		else
		{
			/* vlan_pdns[] is shared with WWAN PDNs; with dual WLAN STA (wlan0+wlan1)
			 * each STA may occupy any free slot — scan the full table. */
			for(int i = 0; i < IPA_MAX_NUM_HW_PDNS; i++)
			{
				if(vlan_pdns[i].public_ip == vlanup_data->ipv4_addr)
				{
					available_idx = -1;
					for(int j = 0; j < IPA_MAX_NUM_HW_PDNS; j++)
					{
						if(vlanup_data->VlanID == vlan_pdns[i].associated_VIDs[j])
						{
							IPACM_LOG(IPACM_LOG_DEBUG, "found existing PDN entry in %d, with vlan %d\n",
									i, vlanup_data->VlanID);
							return;
						}
						else if((vlan_pdns[i].associated_VIDs[j] == 0) && (available_idx == -1))
						{
							available_idx = j;
						}
					}
					if(available_idx != -1)
					{
						IPACM_LOG(IPACM_LOG_DEBUG, "found existing PDN in slot %d, adding VLAN %d at vlan-idx %d\n",
							i, vlanup_data->VlanID, available_idx);
						vlan_pdns[i].associated_VIDs[available_idx] = vlanup_data->VlanID;
						vlan_pdns[i].VID_cnt++;
						IPACM_LOG(IPACM_LOG_DEBUG, "Now no of vlans mapped to PDN slot %d is %d\n",
								i, vlan_pdns[i].VID_cnt);
						goto sta_flush_temp;
					}
					/* same IP but no free VID slot — not expected; fall through to error */
					IPACM_LOG(IPACM_LOG_ERR, "No free VID slot in existing STA PDN slot %d\n", i);
					return;
				}
			}

			/* new STA public IP: allocate the first free slot in the shared table. */
			for(int i = 0; i < IPA_MAX_NUM_HW_PDNS; i++)
			{
				if(vlan_pdns[i].public_ip == 0)
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "Allocating STA PDN slot %d for ip=0x%X vid=%d\n",
						i, vlanup_data->ipv4_addr, vlanup_data->VlanID);
					vlan_pdns[i].VID_cnt = 0;
					vlan_pdns[i].public_ip = vlanup_data->ipv4_addr;
					vlan_pdns[i].associated_VIDs[vlan_pdns[i].VID_cnt] = vlanup_data->VlanID;
					vlan_pdns[i].VID_cnt++;
					num_vlan_pdns++;
					goto sta_flush_temp;
				}
			}
			IPACM_LOG(IPACM_LOG_ERR, "No free PDN slot for STA ip=0x%X\n", vlanup_data->ipv4_addr);
			return;

sta_flush_temp:
			IPACM_LOG(IPACM_LOG_DEBUG, "PDN table added successfully for STA\n");
			if(!isNatThreadStart)
			{
				IPACM_LOG(IPACM_LOG_DEBUG,"creating nat threads\n");
				CreateNatThreads();
			}
		}
	}
	else
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "ipv4 address for new PDN 0x%X\n", vlanup_data->ipv4_addr);
		if(nat_inst->AddPdn(vlanup_data->ipv4_addr, vlanup_data->mux_id, false,
			(vlanup_data->ip_pass_enable && !vlanup_data->ip_pass_skip_nat)))
		{
			IPACM_LOG(IPACM_LOG_ERR, "failed adding pdn, num_vlan_pdns %d\n", num_vlan_pdns);
		}
		else
		{
			/* Check if pdn is allocated as well as saved in vlan pdn cache*/
			for(int i = 1; i < IPA_MAX_NUM_HW_PDNS; i++)
			{
				available_idx = -1;
				if(vlan_pdns[i].public_ip == vlanup_data->ipv4_addr)
				{
					for(int j = 0; j < IPA_MAX_NUM_HW_PDNS; j ++)
					{
						if (vlanup_data->VlanID == vlan_pdns[i].associated_VIDs[j])
						{
							IPACM_LOG(IPACM_LOG_DEBUG, "found existing PDN entry in %d, with vlan %d\n", i, vlanup_data->VlanID);
							return;
						}
						else if((vlan_pdns[i].associated_VIDs[j] == 0) && (available_idx == -1))
						{
							available_idx = j;
						}
					}
					if (available_idx != -1)
					{
						IPACM_LOG(IPACM_LOG_DEBUG, "found existing PDN entry in %d, but got new VLAN id. "
							   "Adding vlan %d to the entry to pdn vlan index is %d\n",
								 i, vlanup_data->VlanID, available_idx);
						vlan_pdns[i].associated_VIDs[available_idx] = vlanup_data->VlanID;
						vlan_pdns[i].VID_cnt++;
						IPACM_LOG(IPACM_LOG_DEBUG, "Now no of vlans mapped to PDN entry in 0 is %d\n",
								vlan_pdns[i].VID_cnt);
						return;
					}
				}
			}

			for(int i = 1; i < IPA_MAX_NUM_HW_PDNS; i++)
			{
				if(vlan_pdns[i].public_ip == 0)
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "found empty PDN entry in %d num_vlan_pdns %d\n", i, num_vlan_pdns);
					vlan_pdns[i].VID_cnt = 0;
					vlan_pdns[i].public_ip = vlanup_data->ipv4_addr;
					vlan_pdns[i].associated_VIDs[vlan_pdns[i].VID_cnt] = vlanup_data->VlanID;
					vlan_pdns[i].VID_cnt++;
					vlan_pdns[i].ip_pass_enable = vlanup_data->ip_pass_enable;
					vlan_pdns[i].ip_pass_dummy_ip = vlanup_data->ip_pass_dummy_ip;
					vlan_pdns[i].ip_pass_skip_nat = vlanup_data->ip_pass_skip_nat;
					num_vlan_pdns++;
					break;
				}
			}
			if(!isNatThreadStart)
			{
				IPACM_LOG(IPACM_LOG_DEBUG,"creating nat threads\n");
				CreateNatThreads();
			}
		}
	}
}
#endif

void IPACM_ConntrackListener::TriggerWANUp(void *in_param)
{
	 ipacm_event_iface_up *wanup_data = (ipacm_event_iface_up *)in_param;
	 uint8_t mux_id;

	 IPACM_LOG(IPACM_LOG_INFO, "Recevied below information during wanup: "
			 	   "if_name:%s, ipv4_address:0x%x mux_id:%d, xlat_mux_id:%d\n",
					wanup_data->ifname, wanup_data->ipv4_addr, wanup_data->mux_id,
					wanup_data->xlat_mux_id);

	 if(wanup_data->ipv4_addr == 0)
	 {
		 IPACM_LOG(IPACM_LOG_ERR, "Invalid ipv4 address,ignoring IPA_HANDLE_WAN_UP event\n");
		 return;
	 }
#ifdef FEATURE_VLAN_MPDN
	 if(WanUp)
	 {
		 if(wanup_data->ipv4_addr == wan_ipaddr)
		 {
			 IPACM_LOG(IPACM_LOG_ERR, "WanUpAddreess hasn't changed, ignoring\n");
			 return;
		 }
		 IPACM_LOG(IPACM_LOG_DEBUG, "WanUpAddreess changed STA %d->%d, IF %s->%s\n",
			 isStaMode, wanup_data->is_sta, wan_ifname, wanup_data->ifname);

		 if(!IPACM_Iface::ipacmcfg->ipacm_mpdn_enable)
		 {
			 IPACM_LOG(IPACM_LOG_DEBUG, "Wan still up, ignore\n");
			 return;
		 }
		 /*
		  * if backhaul changed, we can safely remove previous pdn to
		  * make sure we have space in pdn table
		  */
		 if(wanup_data->is_sta != isStaMode)
			nat_inst->RemovePdn(wan_ipaddr);
	 }
#endif

	 WanUp = true;
	 isStaMode = wanup_data->is_sta;
	 IPACM_LOG(IPACM_LOG_DEBUG,"isStaMode: %d\n", isStaMode);

	 wan_ipaddr = wanup_data->ipv4_addr;
	 memcpy(wan_ifname, wanup_data->ifname, sizeof(wan_ifname));

	 if(nat_inst != NULL)
	 {
	   if (wanup_data->mux_id == 0)
	   	 mux_id = wanup_data->xlat_mux_id;
	   else
	   	 mux_id = wanup_data->mux_id;
#ifdef FEATURE_VLAN_MPDN
	   if(wanup_data->is_sta)
		nat_inst->AddPdn(wanup_data->ipv4_addr, mux_id, true);
	   else
		nat_inst->AddPdn(wanup_data->ipv4_addr, mux_id, false, (ip_pass_enable_default_pdn && !ip_pass_skip_nat_default_pdn));
#else
		 nat_inst->AddTable(wanup_data->ipv4_addr, mux_id, isStaMode);
#endif
	 }

	 IPACM_LOG(IPACM_LOG_INFO, "creating nat threads\n");
	 CreateNatThreads();
}

void IPACM_ConntrackListener::TriggerWANUp_v6(const ipacm_event_iface_up* evt_data)
{
	if (!IsIpv6CTEnabled())
	{
		IPACM_LOG(IPACM_LOG_DEBUG,"Ignoring\n");
		return;
	}

	if(WanUp_v6)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "Already WAN UP. Ignoring..\n");
		return;
	}

	if(!IPACM_Iface::ipacmcfg->ipacm_socksv5_enable)
	{
		if (!wan_ipaddr_v6.Valid())
		{
			IPACM_LOG(IPACM_LOG_ERR, "Invalid WAN address,ignoring WAN UP event\n");
			return;
		}
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "Recevied below information during wanup\n");
	IPACM_LOG(IPACM_LOG_DEBUG, "if_name: %s\n", evt_data->ifname);
	wan_ipaddr_v6.DebugDump("WAN");

	isStaMode = evt_data->is_sta;

	memcpy(wan_ifname, evt_data->ifname, sizeof(wan_ifname));

	if(!ipv6ct_inst)
		ipv6ct_inst = Ipv6ct::GetInstance();

	ipv6ct_inst->AddTable(evt_data->ipv6_prefix);

	IPACM_LOG(IPACM_LOG_DEBUG, "creating nat threads\n");

	CreateNatThreads();
	WanUp_v6 = true;

	IPACM_LOG(IPACM_LOG_DEBUG, "return\n");
}

int IPACM_ConntrackListener::CreateConnTrackThreads(void)
{
	int ret;
	pthread_t tcp_thread = 0, udp_thread = 0;

	if(isCTReg == false)
	{
		ret = pthread_create(&tcp_thread, NULL, IPACM_ConntrackClient::TCPRegisterWithConnTrack, NULL);
		if(0 != ret)
		{
			IPACM_LOG(IPACM_LOG_ERR, "unable to create TCP conntrack event listner thread\n");
			perror("unable to create TCP conntrack\n");
			IPACM_LOG(IPACM_LOG_ERR, "unable to create TCP conntrack\n");
			goto error;
		}

		IPACM_LOG(IPACM_LOG_INFO, "created TCP conntrack event listner thread\n");
		if(pthread_setname_np(tcp_thread, "tcp ct listener") != 0)
		{
			IPACM_LOG(IPACM_LOG_ERR, "unable to set thread name\n");
		}

		ret = pthread_create(&udp_thread, NULL, IPACM_ConntrackClient::UDPRegisterWithConnTrack, NULL);
		if(0 != ret)
		{
			IPACM_LOG(IPACM_LOG_ERR, "unable to create UDP conntrack event listner thread\n");
			perror("unable to create UDP conntrack\n");
			IPACM_LOG(IPACM_LOG_ERR, "unable to create UDP conntrack\n");
			goto error;
		}

		IPACM_LOG(IPACM_LOG_INFO, "created UDP conntrack event listner thread\n");
		if(pthread_setname_np(udp_thread, "udp ct listener") != 0)
		{
			IPACM_LOG(IPACM_LOG_ERR, "unable to set thread name\n");
		}

		isCTReg = true;
	}

	return 0;

error:
	return -1;
}
int IPACM_ConntrackListener::CreateNatThreads(void)
{
	int ret;
	pthread_t udpcto_thread = 0;

	if(isNatThreadStart == false)
	{
		ret = pthread_create(&udpcto_thread, NULL, IPACM_ConntrackClient::UDPConnTimeoutUpdate, NULL);
		if(0 != ret)
		{
			IPACM_LOG(IPACM_LOG_ERR, "unable to create udp conn timeout thread\n");
			perror("unable to create udp conn timeout\n");
			IPACM_LOG(IPACM_LOG_ERR, "unable to create udp conn timeout\n");
			goto error;
		}

		IPACM_LOG(IPACM_LOG_INFO, "created upd conn timeout thread\n");
		if(pthread_setname_np(udpcto_thread, "udp conn timeout") != 0)
		{
			IPACM_LOG(IPACM_LOG_ERR, "unable to set thread name\n");
		}

		isNatThreadStart = true;
	}
	return 0;

error:
	return -1;
}

#ifdef FEATURE_VLAN_MPDN
void IPACM_ConntrackListener::HandleVlanDown(void *in_param)
{
	ipacm_event_vlan_pdn *vlanup_data = (ipacm_event_vlan_pdn *)in_param;
	bool remove_pdn = false;
	IPACM_LOG(IPACM_LOG_DEBUG, "Recevied below information during VLAN DOWN up,\n");
	IPACM_LOG(IPACM_LOG_DEBUG, "IPType: %d, vlan_id:%d, mux id %d\n",
		vlanup_data->iptype,
		vlanup_data->VlanID,
		vlanup_data->mux_id);
	if(nat_inst == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, " no nat_inst\n");
		return;
	}

	if((vlanup_data->iptype == IPA_IP_v4) ||
		(vlanup_data->iptype == IPA_IP_MAX))
	{
		if(vlanup_data->VlanID > 0)
		{
			/* If handle vlan down with last vlan for pdn then remove pdn */
			for(int i = 0; i < IPA_MAX_NUM_HW_PDNS; i++)
			{
				if(vlan_pdns[i].public_ip == vlanup_data->ipv4_addr)
				{
					for(int j = 0; j < IPA_MAX_NUM_SW_PDNS; j++)
					{
						if(vlan_pdns[i].associated_VIDs[j] == vlanup_data->VlanID)
						{
							vlan_pdns[i].associated_VIDs[j] = 0;
							vlan_pdns[i].VID_cnt--;
							if(vlan_pdns[i].VID_cnt == 0)
							{
								remove_pdn = true;
								break;
							}
							else
							{
								IPACM_LOG(IPACM_LOG_INFO, "VLAN PDN is up, return\n");
								return;
							}
						}
					}
					if(remove_pdn == true)
						break;
				}
			}
		}

		IPACM_LOG(IPACM_LOG_DEBUG, "removing PDN ipv4 address 0x%X\n", vlanup_data->ipv4_addr);
		nat_inst->RemovePdn(vlanup_data->ipv4_addr);

		for(int i = 0; i < IPA_MAX_NUM_HW_PDNS; i++)
		{
			if(vlan_pdns[i].public_ip == vlanup_data->ipv4_addr)
			{
				IPACM_LOG(IPACM_LOG_INFO, "removing pdn entry in %d\n", i);
				vlan_pdns[i].public_ip = 0;
				memset(vlan_pdns[i].associated_VIDs, 0, IPA_MAX_NUM_SW_PDNS * sizeof(vlan_pdns[i].associated_VIDs[0]));
				vlan_pdns[i].VID_cnt = 0;
				vlan_pdns[i].ip_pass_dummy_ip = 0;
				vlan_pdns[i].ip_pass_enable = 0;
				vlan_pdns[i].ip_pass_skip_nat = 0;
				num_vlan_pdns--;
				break;
			}
		}
	}
}

void IPACM_ConntrackListener::HandleVlanDownV6(void *in_param)
{
	ipacm_event_vlan_pdn *vlandown_data = (ipacm_event_vlan_pdn *)in_param;
	bool delete_table = false;
	IPACM_LOG(IPACM_LOG_DEBUG, "Received below information during VLAN PDN down,\n");
	IPACM_LOG(IPACM_LOG_DEBUG, "IPType: %d, vlan_id:%d, mux id %d\n",
		vlandown_data->iptype,
		vlandown_data->VlanID,
		vlandown_data->mux_id);

	if(ipv6ct_inst == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, " no ipv6ct_inst\n");
		return;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "ipv6 prefix for PDN 0x%08x:%08x\n", vlandown_data->ipv6_prefix[0], vlandown_data->ipv6_prefix[1]);

	if(!vlandown_data->ipv6_prefix[0] || !vlandown_data->ipv6_prefix[1])
	{
		IPACM_LOG(IPACM_LOG_ERR, "ipv6 address is invalid, iptype %d\n", vlandown_data->iptype);
		return;
	}

	if(vlandown_data->VlanID > 0)
	{
		/* If handle vlan down is with last vlan for pdn then remove table */
		for(int i = 0; i < IPA_MAX_NUM_HW_PDNS; i++)
		{
			if((v6_vlan_pdns[i].ipv6_prefix[0] == vlandown_data->ipv6_prefix[0]) &&
				(v6_vlan_pdns[i].ipv6_prefix[1] == vlandown_data->ipv6_prefix[1]))
			{
				for(int j = 0; j < IPA_MAX_NUM_SW_PDNS; j++)
				{
					if(v6_vlan_pdns[i].associated_VIDs[j] == vlandown_data->VlanID)
					{
						v6_vlan_pdns[i].associated_VIDs[j] = 0;
						v6_vlan_pdns[i].VID_cnt--;
						if(v6_vlan_pdns[i].VID_cnt == 0)
						{
							delete_table = true;
							break;
						}
						else
						{
							IPACM_LOG(IPACM_LOG_DEBUG, "V6 VLAN PDN is up, return\n");
							return;
						}
					}
				}
				if(delete_table == true)
					break;
			}
		}
	}
	/* Delete VLAN PDN cache */
	for(int i = 0; i < IPA_MAX_NUM_HW_PDNS; i++)
	{
		if((v6_vlan_pdns[i].ipv6_prefix[0] == vlandown_data->ipv6_prefix[0]) &&
			(v6_vlan_pdns[i].ipv6_prefix[1] == vlandown_data->ipv6_prefix[1]))
		{
			memset(v6_vlan_pdns[i].associated_VIDs, 0, IPA_MAX_NUM_SW_PDNS * sizeof(v6_vlan_pdns[i].associated_VIDs[0]));
					v6_vlan_pdns[i].ipv6_prefix[0] = 0;
					v6_vlan_pdns[i].ipv6_prefix[1] = 0;
					v6_vlan_pdns[i].VID_cnt = 0;
					num_v6_vlan_pdns--;
			ipv6ct_inst->DeleteTable(vlandown_data->ipv6_prefix,num_v6_vlan_pdns);
		}
	}
}
#endif

void IPACM_ConntrackListener::TriggerWANDown(uint32_t wan_addr)
{
#ifdef FEATURE_VLAN_MPDN
	IPACM_LOG(IPACM_LOG_INFO, "Removing default ipv4 pdn with\n");
#else
	IPACM_LOG(IPACM_LOG_INFO, "Deleting ipv4 nat table with\n");
#endif
	IPACM_LOG(IPACM_LOG_INFO, " public ip address(0x%x): %d.%d.%d.%d\n", wan_addr,
		((wan_addr >> 24) & 0xFF), ((wan_addr >> 16) & 0xFF),
		((wan_addr >> 8) & 0xFF), (wan_addr & 0xFF));

#ifdef FEATURE_VLAN_MPDN
	if(IPACM_Iface::ipacmcfg->ipacm_mpdn_enable)
	{
		if(wan_addr == wan_ipaddr)
		{
			WanUp = false;
			wan_ipaddr = 0;
			ip_pass_enable_default_pdn = 0;
			ip_pass_skip_nat_default_pdn = 0;
			ip_pass_dummy_ip_default_pdn = 0;
		}
	}
	else
#endif
	{
		WanUp = false;
		wan_ipaddr = 0;
		ip_pass_enable_default_pdn = 0;
		ip_pass_skip_nat_default_pdn = 0;
		ip_pass_dummy_ip_default_pdn = 0;
	}

	if(nat_inst != NULL)
	{
#ifdef FEATURE_VLAN_MPDN
		nat_inst->RemovePdn(wan_addr);
#else
		nat_inst->DeleteTable(wan_addr);
#endif
	}
}

void IPACM_ConntrackListener::TriggerWANDown_v6(const uint32_t* ipv6_addr)
{
	if (!IsIpv6CTEnabled())
	{
		IPACM_LOG(IPACM_LOG_DEBUG,"Ignoring\n");
		return;
	}

	WanUp_v6 = false;
	Ipv6IpAddress wan_addr;
	wan_addr.CreateFromArray(ipv6_addr, false);

	if(!IPACM_Iface::ipacmcfg->ipacm_socksv5_enable)
	{
		if (wan_addr != wan_ipaddr_v6)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "WAN IP address is not matching\n");
			return;
		}
		wan_addr.DebugDump("Deleting the table with");
	}
	/* delete entries one by one to ensure all uc activation entries gets removed */
	ipv6ct_inst->DeleteTable(ipv6_addr, num_v6_vlan_pdns);
	IPACM_LOG(IPACM_LOG_DEBUG, "return\n");
}

void ParseCTMessage(struct nf_conntrack *ct)
{
	 uint32_t status, timeout;
	 IPACM_LOG(IPACM_LOG_DEBUG,"Printing conntrack parameters\n");

	 iptodot("ATTR_IPV4_SRC = ATTR_ORIG_IPV4_SRC:", nfct_get_attr_u32(ct, ATTR_ORIG_IPV4_SRC));
	 iptodot("ATTR_IPV4_DST = ATTR_ORIG_IPV4_DST:", nfct_get_attr_u32(ct, ATTR_ORIG_IPV4_DST));
	 IPACM_LOG(IPACM_LOG_DEBUG,"ATTR_PORT_SRC = ATTR_ORIG_PORT_SRC: 0x%x\n", nfct_get_attr_u16(ct, ATTR_ORIG_PORT_SRC));
	 IPACM_LOG(IPACM_LOG_DEBUG,"ATTR_PORT_DST = ATTR_ORIG_PORT_DST: 0x%x\n", nfct_get_attr_u16(ct, ATTR_ORIG_PORT_DST));

	 iptodot("ATTR_REPL_IPV4_SRC:", nfct_get_attr_u32(ct, ATTR_REPL_IPV4_SRC));
	 iptodot("ATTR_REPL_IPV4_DST:", nfct_get_attr_u32(ct, ATTR_REPL_IPV4_DST));
	 IPACM_LOG(IPACM_LOG_DEBUG,"ATTR_REPL_PORT_SRC: 0x%x\n", nfct_get_attr_u16(ct, ATTR_REPL_PORT_SRC));
	 IPACM_LOG(IPACM_LOG_DEBUG,"ATTR_REPL_PORT_DST: 0x%x\n", nfct_get_attr_u16(ct, ATTR_REPL_PORT_DST));

	 iptodot("ATTR_SNAT_IPV4:", nfct_get_attr_u32(ct, ATTR_SNAT_IPV4));
	 iptodot("ATTR_DNAT_IPV4:", nfct_get_attr_u32(ct, ATTR_DNAT_IPV4));
	 IPACM_LOG(IPACM_LOG_DEBUG,"ATTR_SNAT_PORT: 0x%x\n", nfct_get_attr_u16(ct, ATTR_SNAT_PORT));
	 IPACM_LOG(IPACM_LOG_DEBUG,"ATTR_DNAT_PORT: 0x%x\n", nfct_get_attr_u16(ct, ATTR_DNAT_PORT));

	 IPACM_LOG(IPACM_LOG_DEBUG,"ATTR_MARK: 0x%x\n", nfct_get_attr_u32(ct, ATTR_MARK));
	 IPACM_LOG(IPACM_LOG_DEBUG,"ATTR_USE: 0x%x\n", nfct_get_attr_u32(ct, ATTR_USE));
	 IPACM_LOG(IPACM_LOG_DEBUG,"ATTR_ID: 0x%x\n", nfct_get_attr_u32(ct, ATTR_ID));

	 status = nfct_get_attr_u32(ct, ATTR_STATUS);
	 IPACM_LOG(IPACM_LOG_DEBUG,"ATTR_STATUS: 0x%x\n", status);

	 timeout = nfct_get_attr_u32(ct, ATTR_TIMEOUT);
	 IPACM_LOG(IPACM_LOG_DEBUG,"ATTR_TIMEOUT: 0x%x\n", timeout);

	 if(IPS_SRC_NAT & status)
	 {
			IPACM_LOG(IPACM_LOG_DEBUG,"IPS_SRC_NAT set\n");
	 }

	 if(IPS_DST_NAT & status)
	 {
			IPACM_LOG(IPACM_LOG_DEBUG,"IPS_DST_NAT set\n");
	 }

	 if(IPS_SRC_NAT_DONE & status)
	 {
			IPACM_LOG(IPACM_LOG_DEBUG,"IPS_SRC_NAT_DONE set\n");
	 }

	 if(IPS_DST_NAT_DONE & status)
	 {
			IPACM_LOG(IPACM_LOG_DEBUG," IPS_DST_NAT_DONE set\n");
	 }

	 return;
}

void ParseCTV6Message(struct nf_conntrack *ct)
{
	 uint32_t status, timeout;
	 struct nfct_attr_grp_ipv6 orig_params;
	 struct nfct_attr_grp_ipv6 repl_params;
	 uint8_t l4proto, tcp_flags, tcp_state;

	 IPACM_LOG(IPACM_LOG_DEBUG,"Printing conntrack parameters\n");

	 nfct_get_attr_grp(ct, ATTR_GRP_ORIG_IPV6, (void *)&orig_params);
#ifdef FEATURE_IPV6_NAT
	 nfct_get_attr_grp(ct, ATTR_GRP_REPL_IPV6, (void *)&repl_params);
#endif
	 IPACM_LOG(IPACM_LOG_DEBUG,"Orig src_v6_addr: 0x%08x%08x%08x%08x\n", orig_params.src[0], orig_params.src[1],
                	orig_params.src[2], orig_params.src[3]);
	IPACM_LOG(IPACM_LOG_DEBUG,"Orig dst_v6_addr: 0x%08x%08x%08x%08x\n", orig_params.dst[0], orig_params.dst[1],
                	orig_params.dst[2], orig_params.dst[3]);
#ifdef FEATURE_IPV6_NAT
	IPACM_LOG(IPACM_LOG_DEBUG,"Repl src_v6_addr: 0x%08x%08x%08x%08x\n", repl_params.src[0], repl_params.src[1],
		repl_params.src[2], repl_params.src[3]);
	IPACM_LOG(IPACM_LOG_DEBUG,"Repl dst_v6_addr: 0x%08x%08x%08x%08x\n", repl_params.dst[0], repl_params.dst[1],
		repl_params.dst[2], repl_params.dst[3]);
#endif
	 IPACM_LOG(IPACM_LOG_DEBUG,"ATTR_PORT_SRC = ATTR_ORIG_PORT_SRC: 0x%x\n", nfct_get_attr_u16(ct, ATTR_ORIG_PORT_SRC));
	 IPACM_LOG(IPACM_LOG_DEBUG,"ATTR_PORT_DST = ATTR_ORIG_PORT_DST: 0x%x\n", nfct_get_attr_u16(ct, ATTR_ORIG_PORT_DST));
#ifdef FEATURE_IPV6_NAT
	 IPACM_LOG(IPACM_LOG_DEBUG,"ATTR_PORT_SRC = ATTR_REPL_PORT_SRC: 0x%x\n", nfct_get_attr_u16(ct, ATTR_REPL_PORT_SRC));
	 IPACM_LOG(IPACM_LOG_DEBUG,"ATTR_PORT_DST = ATTR_REPL_PORT_DST: 0x%x\n", nfct_get_attr_u16(ct, ATTR_REPL_PORT_DST));
#endif

	 IPACM_LOG(IPACM_LOG_DEBUG,"ATTR_MARK: 0x%x\n", nfct_get_attr_u32(ct, ATTR_MARK));
	 IPACM_LOG(IPACM_LOG_DEBUG,"ATTR_USE: 0x%x\n", nfct_get_attr_u32(ct, ATTR_USE));
	 IPACM_LOG(IPACM_LOG_DEBUG,"ATTR_ID: 0x%x\n", nfct_get_attr_u32(ct, ATTR_ID));

	 timeout = nfct_get_attr_u32(ct, ATTR_TIMEOUT);
	 IPACM_LOG(IPACM_LOG_DEBUG,"ATTR_TIMEOUT: 0x%x\n", timeout);

	 status = nfct_get_attr_u32(ct, ATTR_STATUS);
	 IPACM_LOG(IPACM_LOG_DEBUG,"ATTR_STATUS: 0x%x\n", status);

	 l4proto = nfct_get_attr_u8(ct, ATTR_ORIG_L4PROTO);
	 IPACM_LOG(IPACM_LOG_DEBUG,"ATTR_ORIG_L4PROTO: 0x%x\n", l4proto);
	 if(l4proto == IPPROTO_TCP)
	 {
		tcp_state = nfct_get_attr_u8(ct, ATTR_TCP_STATE);
		IPACM_LOG(IPACM_LOG_DEBUG,"ATTR_TCP_STATE: 0x%x\n", tcp_state);

		tcp_flags =  nfct_get_attr_u8(ct, ATTR_TCP_FLAGS_ORIG);
		IPACM_LOG(IPACM_LOG_DEBUG,"ATTR_TCP_FLAGS_ORIG: 0x%x\n", tcp_flags);
	 }

	 return;
}

#ifdef CT_OPT
void IPACM_ConntrackListener::ProcessCTV6Message(void *param)
{
	ipacm_ct_evt_data *evt_data = (ipacm_ct_evt_data *)param;
	u_int8_t l4proto = 0;
	uint32_t status = 0;
	struct nf_conntrack *ct = evt_data->ct;

#ifdef IPACM_DEBUG
	 char buf[1024];

	 /* Process message and generate ioctl call to kernel thread */
	 nfct_snprintf(buf, sizeof(buf), evt_data->ct,
								 evt_data->type, NFCT_O_PLAIN, NFCT_OF_TIME);
	 IPACM_LOG(IPACM_LOG_DEBUG,"%s\n", buf);
	 ParseCTV6Message(ct);
#endif

	if(p_lan2lan == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Lan2Lan Instance is null\n");
		goto IGNORE;
	}

	status = nfct_get_attr_u32(ct, ATTR_STATUS);
	if((IPS_DST_NAT & status) || (IPS_SRC_NAT & status))
	{
		IPACM_LOG(IPACM_LOG_DEBUG,"Either Destination or Source nat flag Set\n");
		goto IGNORE;
	}

	l4proto = nfct_get_attr_u8(ct, ATTR_ORIG_L4PROTO);
	if(IPPROTO_UDP != l4proto && IPPROTO_TCP != l4proto)
	{
		 IPACM_LOG(IPACM_LOG_DEBUG,"Received unexpected protocl %d conntrack message\n", l4proto);
		 goto IGNORE;
	}

	IPACM_LOG(IPACM_LOG_DEBUG,"Neither Destination nor Source nat flag Set\n");
	struct nfct_attr_grp_ipv6 orig_params;
	nfct_get_attr_grp(ct, ATTR_GRP_ORIG_IPV6, (void *)&orig_params);

	ipacm_event_connection lan2lan_conn;
	lan2lan_conn.iptype = IPA_IP_v6;
	memcpy(lan2lan_conn.src_ipv6_addr, orig_params.src,
				 sizeof(lan2lan_conn.src_ipv6_addr));
    IPACM_LOG(IPACM_LOG_DEBUG,"Before convert, src_v6_addr: 0x%08x%08x%08x%08x\n", lan2lan_conn.src_ipv6_addr[0], lan2lan_conn.src_ipv6_addr[1],
                	lan2lan_conn.src_ipv6_addr[2], lan2lan_conn.src_ipv6_addr[3]);
    for(int cnt=0; cnt<4; cnt++)
	{
	   lan2lan_conn.src_ipv6_addr[cnt] = ntohl(lan2lan_conn.src_ipv6_addr[cnt]);
	}
	IPACM_LOG(IPACM_LOG_DEBUG,"After convert src_v6_addr: 0x%08x%08x%08x%08x\n", lan2lan_conn.src_ipv6_addr[0], lan2lan_conn.src_ipv6_addr[1],
                	lan2lan_conn.src_ipv6_addr[2], lan2lan_conn.src_ipv6_addr[3]);

	memcpy(lan2lan_conn.dst_ipv6_addr, orig_params.dst,
				 sizeof(lan2lan_conn.dst_ipv6_addr));
	IPACM_LOG(IPACM_LOG_DEBUG,"Before convert, dst_ipv6_addr: 0x%08x%08x%08x%08x\n", lan2lan_conn.dst_ipv6_addr[0], lan2lan_conn.dst_ipv6_addr[1],
                	lan2lan_conn.dst_ipv6_addr[2], lan2lan_conn.dst_ipv6_addr[3]);
    for(int cnt=0; cnt<4; cnt++)
	{
	   lan2lan_conn.dst_ipv6_addr[cnt] = ntohl(lan2lan_conn.dst_ipv6_addr[cnt]);
	}
	IPACM_LOG(IPACM_LOG_DEBUG,"After convert, dst_ipv6_addr: 0x%08x%08x%08x%08x\n", lan2lan_conn.dst_ipv6_addr[0], lan2lan_conn.dst_ipv6_addr[1],
                	lan2lan_conn.dst_ipv6_addr[2], lan2lan_conn.dst_ipv6_addr[3]);

	if(((IPPROTO_UDP == l4proto) && (NFCT_T_NEW == evt_data->type)) ||
		 ((IPPROTO_TCP == l4proto) &&
			(nfct_get_attr_u8(ct, ATTR_TCP_STATE) == TCP_CONNTRACK_ESTABLISHED))
		 )
	{
			p_lan2lan->handle_new_connection(&lan2lan_conn);
	}
	else if((IPPROTO_UDP == l4proto && NFCT_T_DESTROY == evt_data->type) ||
					(IPPROTO_TCP == l4proto &&
					 nfct_get_attr_u8(ct, ATTR_TCP_STATE) == TCP_CONNTRACK_FIN_WAIT))
	{
			p_lan2lan->handle_del_connection(&lan2lan_conn);
	}

IGNORE:
	/* Cleanup item that was allocated during the original CT callback */
	nfct_destroy(ct);
	return;
}
#endif

void IPACM_ConntrackListener::ProcessCTMessage(void *param)
{
	 ipacm_ct_evt_data *evt_data = (ipacm_ct_evt_data *)param;
	 u_int8_t l4proto = 0;

#ifdef IPACM_DEBUG
	 char buf[1024];
	 unsigned int out_flags;

	 /* Process message and generate ioctl call to kernel thread */
	 out_flags = (NFCT_OF_SHOW_LAYER3 | NFCT_OF_TIME | NFCT_OF_ID);
	 nfct_snprintf(buf, sizeof(buf), evt_data->ct,
								 evt_data->type, NFCT_O_PLAIN, out_flags);
	 IPACM_LOG(IPACM_LOG_DEBUG, "%s\n", buf);

	 ParseCTMessage(evt_data->ct);
#endif

	 l4proto = nfct_get_attr_u8(evt_data->ct, ATTR_ORIG_L4PROTO);
	 if(IPPROTO_UDP != l4proto && IPPROTO_TCP != l4proto)
	 {
			IPACM_LOG(IPACM_LOG_DEBUG,"Received unexpected protocl %d conntrack message\n", l4proto);
	 }
	 else
	 {
		ProcessTCPorUDPMsg(evt_data->ct, evt_data->type, l4proto);
	 }

	 /* Cleanup item that was allocated during the original CT callback */
	 nfct_destroy(evt_data->ct);
	 return;
}

bool is_dns_port(struct nf_conntrack *ct)
{
	uint16_t ssport,sdport,rsport, rdport;
	ssport = nfct_get_attr_u16(ct, ATTR_ORIG_PORT_SRC);
	ssport = ntohs(ssport);
	sdport = nfct_get_attr_u16(ct, ATTR_ORIG_PORT_DST);
	sdport = ntohs(sdport);
	rsport = nfct_get_attr_u16(ct, ATTR_REPL_PORT_SRC);
	rsport = ntohs(rsport);
	rdport = nfct_get_attr_u16(ct, ATTR_REPL_PORT_DST);
	rdport = ntohs(rdport);
	if(ssport == 53 || sdport == 53 ||  rdport == 53 || rsport == 53)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, " DNS port return\n");
		return true;
	}
	return false;
}

int v4_conntrack_callback(enum nf_conntrack_msg_type type, struct nf_conntrack *ct, void *data)
{
	char buf[1024];
  	unsigned int out_flags;
	ipacm_cmd_q_data evt_data;
  	ipacm_ct_evt_data *ct_data;

	uint32_t *addr = (uint32_t*)data, orig_src_ip, repl_src_ip, private_ip;

	if(data == NULL)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, " data pointer is NULL\n");
		return NFCT_CB_CONTINUE;
	}

	if(is_dns_port(ct))
	{
		IPACM_LOG(IPACM_LOG_DEBUG, " DNS port return\n");
		return NFCT_CB_CONTINUE;
	}
  	out_flags = (NFCT_OF_SHOW_LAYER3 | NFCT_OF_TIME | NFCT_OF_ID);
  	nfct_snprintf(buf, sizeof(buf), ct,
		type, NFCT_O_PLAIN, out_flags);
  	IPACM_LOG(IPACM_LOG_DEBUG, "\n%s\n", buf);

	private_ip = *addr;
	IPACM_LOG(IPACM_LOG_DEBUG, " ip addr: %x\n", private_ip);
	orig_src_ip =(nfct_get_attr_u32(ct, ATTR_ORIG_IPV4_SRC));
	repl_src_ip = nfct_get_attr_u32(ct, ATTR_REPL_IPV4_SRC);
	orig_src_ip = ntohl(orig_src_ip);
	repl_src_ip = ntohl(repl_src_ip);

	IPACM_LOG(IPACM_LOG_DEBUG, " src ip: %x  , dst ip: %x   private ip = %x ,  %d \n",
		orig_src_ip,repl_src_ip,private_ip,
		(private_ip != orig_src_ip || private_ip!=repl_src_ip));

	if((private_ip == orig_src_ip) || (private_ip == repl_src_ip))
	{
 		out_flags = (NFCT_OF_SHOW_LAYER3 | NFCT_OF_TIME | NFCT_OF_ID);
		nfct_snprintf(buf, sizeof(buf), ct, type, NFCT_O_PLAIN, NFCT_OF_TIME);
		IPACM_LOG(IPACM_LOG_DEBUG, "%s\n", buf);
		ct_data = (ipacm_ct_evt_data *)malloc(sizeof(ipacm_ct_evt_data));
		if(!ct_data)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Unable to allocate memory for ct_data\n");
			return NFCT_CB_CONTINUE;
		}
		memset(&evt_data, 0, sizeof(evt_data));
		ct_data->ct = ct;
  		ct_data->type = type;
		evt_data.event = IPA_PROCESS_CT_MESSAGE;
		evt_data.evt_data = (void *)ct_data;
		if(0 != IPACM_EvtDispatcher::PostEvt(&evt_data))
		{
			IPACM_LOG(IPACM_LOG_ERR, "Error sending Conntrack message to processing thread!\n");
			free(ct_data);
			return NFCT_CB_CONTINUE;
		}
		return NFCT_CB_STOLEN;
	}
	return NFCT_CB_CONTINUE;
}

int v6_conntracks_callback(enum nf_conntrack_msg_type type,struct nf_conntrack *ct,void *data)
{
	struct nfct_attr_grp_ipv6 orig_params;
	struct nfct_attr_grp_ipv6 repl_params;
	ipacm_cmd_q_data evt_data;
  	ipacm_ct_evt_data *ct_data;
	char buf[1024];
	uint32_t ipv6_link_local_prefix = 0xFE800000;
	uint32_t ipv6_link_local_prefix_mask = 0xFFC00000;

	if(data == NULL)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, " data pointer is NULL\n");
		return NFCT_CB_CONTINUE;
	}

	if(is_dns_port(ct))
	{
		IPACM_LOG(IPACM_LOG_DEBUG, " DNS port return\n");
		return NFCT_CB_CONTINUE;
	}

	nfct_get_attr_grp(ct, ATTR_GRP_ORIG_IPV6, (void *)&orig_params);
	nfct_get_attr_grp(ct, ATTR_GRP_REPL_IPV6, (void *)&repl_params);
	orig_params.src[0] = ntohl(orig_params.src[0]);
	orig_params.src[1] = ntohl(orig_params.src[1]);
	orig_params.src[2] = ntohl(orig_params.src[2]);
	orig_params.src[3] = ntohl(orig_params.src[3]);

	repl_params.dst[0] = ntohl(repl_params.dst[0]);
	repl_params.dst[1] = ntohl(repl_params.dst[1]);
	repl_params.dst[2] = ntohl(repl_params.dst[2]);
	repl_params.dst[3] = ntohl(repl_params.dst[3]);

	orig_params.dst[0] = ntohl(orig_params.dst[0]);
	orig_params.dst[1] = ntohl(orig_params.dst[1]);
	orig_params.dst[2] = ntohl(orig_params.dst[2]);
	orig_params.dst[3] = ntohl(orig_params.dst[3]);

	repl_params.src[0] = ntohl(repl_params.src[0]);
	repl_params.src[1] = ntohl(repl_params.src[1]);
	repl_params.src[2] = ntohl(repl_params.src[2]);
	repl_params.src[3] = ntohl(repl_params.src[3]);

	if(((orig_params.src[0] & ipv6_link_local_prefix_mask) ==
	(ipv6_link_local_prefix & ipv6_link_local_prefix_mask))||
	((repl_params.src[0] & ipv6_link_local_prefix_mask) ==
	(ipv6_link_local_prefix & ipv6_link_local_prefix_mask)))
	{
		IPACM_LOG(IPACM_LOG_DEBUG, " link local conntrack return\n");
		return NFCT_CB_CONTINUE;
	}
	uint32_t *ip = (uint32_t*)data;
	IPACM_LOG(IPACM_LOG_DEBUG, "ipv6 add = 0x%08x%08x%08x%08x \n", ip[0],ip[1],ip[2],ip[3]);
	IPACM_LOG(IPACM_LOG_DEBUG, "\n Orig src_v6_addr: 0x%08x%08x%08x%08x\n",
		orig_params.src[0], orig_params.src[1], orig_params.src[2], orig_params.src[3]);
	IPACM_LOG(IPACM_LOG_DEBUG, "\n Orig dst_v6_addr: 0x%08x%08x%08x%08x\n",
		orig_params.dst[0], orig_params.dst[1], orig_params.dst[2], orig_params.dst[3]);
	IPACM_LOG(IPACM_LOG_DEBUG, "\n repl src_v6_addr: 0x%08x%08x%08x%08x\n",
		repl_params.src[0], repl_params.src[1], repl_params.src[2], repl_params.src[3]);
	IPACM_LOG(IPACM_LOG_DEBUG, "\n dst_v6_addr: 0x%08x%08x%08x%08x\n",
		repl_params.dst[0], repl_params.dst[1], repl_params.dst[2], repl_params.dst[3]);
	IPACM_LOG(IPACM_LOG_DEBUG, " \n %d    %d  %d   %d \n", !memcmp(orig_params.src, ip, sizeof(orig_params.src)),
		!memcmp(repl_params.dst, ip, sizeof(repl_params.dst)),
		!memcmp(orig_params.dst, ip, sizeof(orig_params.dst)),
		!memcmp(repl_params.src, ip, sizeof(repl_params.src)));


	if(((!memcmp(orig_params.src, ip, sizeof(orig_params.src))) &&
	(!memcmp(repl_params.dst, ip, sizeof(repl_params.dst)))) ||
	((!memcmp(orig_params.dst, ip, sizeof(orig_params.dst))) &&
	(!memcmp(repl_params.src, ip, sizeof(repl_params.src)))))
	{
		nfct_snprintf(buf, sizeof(buf), ct, type, NFCT_O_PLAIN, NFCT_OF_TIME);
		IPACM_LOG(IPACM_LOG_DEBUG, "%s\n", buf);
		ct_data = (ipacm_ct_evt_data *)malloc(sizeof(ipacm_ct_evt_data));
		if(!ct_data)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Unable to allocate memory for ct_data\n");
			return NFCT_CB_CONTINUE;
		}
		memset(&evt_data, 0, sizeof(evt_data));
		memset(ct_data, 0, sizeof(ipacm_ct_evt_data));

		ct_data->ct = ct;
  		ct_data->type = type;
		evt_data.event = IPA_PROCESS_CT_MESSAGE_V6;
		evt_data.evt_data = (void *)ct_data;
		if(0 != IPACM_EvtDispatcher::PostEvt(&evt_data))
		{
			IPACM_LOG(IPACM_LOG_ERR, "Error sending Conntrack message to processing thread!\n");
			free(ct_data);
			return NFCT_CB_CONTINUE;
	  	}
		return NFCT_CB_STOLEN;
	}

	return NFCT_CB_CONTINUE;
}

void* query_conntracks(void *arguments)
{
	int ret;
	struct nfct_handle *handle = NULL;
	struct nf_conntrack *ct;
	struct query_nl_conntrack *args = (struct query_nl_conntrack *)arguments;
	int family;

	if (args == NULL) {
		IPACM_LOG(IPACM_LOG_ERR, "query_conntracks: NULL arguments\n");
		goto exit;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "quering ct for ipv4 %d \n",args->is_ipv4);
	IPACM_LOG(IPACM_LOG_DEBUG, "quering ct for ipv6 %d \n",args->is_ipv6);

	if(args->is_ipv4)
	{
		family = AF_INET;
	}
	else if(args->is_ipv6)
	{
		family = AF_INET6;
	}
	else
	{
		IPACM_LOG(IPACM_LOG_ERR, "Invalid address family\n");
		goto exit;
	}

	ct = nfct_new();

	if (!ct) {
		IPACM_LOG(IPACM_LOG_ERR, "nfct_new failed\n");
		goto exit;
	}

	handle = nfct_open(CONNTRACK, 0);

	if (!handle) {
		IPACM_LOG(IPACM_LOG_ERR, "nfct_open failed\n");
		nfct_destroy(ct);
		goto exit;
	}

	if(family == AF_INET)
	{
		nfct_callback_register(handle, NFCT_T_ALL, v4_conntrack_callback, &args->ipv4_addr);
		IPACM_LOG(IPACM_LOG_DEBUG, "querying ipv4 conntracks for 0x%X\n", args->ipv4_addr);
	}
	else if(family == AF_INET6)
	{
		nfct_callback_register(handle, NFCT_T_ALL, v6_conntracks_callback, args->ipv6_addr);
		IPACM_LOG(IPACM_LOG_DEBUG, "querying ipv6 conntracks for  0x%08x:%08x:%08x:%08x\n", args->ipv6_addr[0],
						args->ipv6_addr[1], args->ipv6_addr[2],
						args->ipv6_addr[3]);
	}

	ret = nfct_query(handle, NFCT_Q_DUMP, &family);

	if (ret == -1)
	{
		IPACM_LOG(IPACM_LOG_ERR, "(%d)(%s)\n", ret, strerror(errno));
	}
	else
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "(OK)\n");
	}

	nfct_destroy(ct);
	nfct_close(handle);

exit:
	if (args) {
		if(args->is_ipv4)
			IPACM_LOG(IPACM_LOG_DEBUG,"Exited the conntrack query thread created for IPv4: 0x%X\n", args->ipv4_addr);
		else if(args->is_ipv6)
			IPACM_LOG(IPACM_LOG_DEBUG,"Exited the conntrack query thread created for IPv6: 0x%08x:%08x:%08x:%08x\n", args->ipv6_addr[0],
						args->ipv6_addr[1], args->ipv6_addr[2], args->ipv6_addr[3]);

		free(args);
	}
	pthread_exit((void*) 0);
	return 0;
}

void IPACM_ConntrackListener::ProcessCTMessage_v6(const ipacm_ct_evt_data* evt_data, NatEntryBase& entry)
{
#ifdef IPACM_DEBUG
	char buf[1024];

	/* Process message and generate ioctl call to kernel thread */
	nfct_snprintf(buf, sizeof(buf), evt_data->ct, evt_data->type, NFCT_O_PLAIN, NFCT_OF_TIME);
	IPACM_LOG(IPACM_LOG_DEBUG,"%s\n", buf);

	entry.isSocksV5 = false;

	ParseCTV6Message(evt_data->ct);
#endif

	if (entry.Valid())
	{
		ProcessTCPorUDPMsg_v6(evt_data, entry);
	}

	/* Cleanup item that was allocated during the original CT callback */
	nfct_destroy(evt_data->ct);
	IPACM_LOG(IPACM_LOG_DEBUG, "return\n");
}

#if defined(FEATURE_SOCKSv5) && defined (IPA_SOCKV5_EVENT_MAX)
void IPACM_ConntrackListener::ProcessSocksv5Conn(ipa_socksv5_msg *socksv5_info, bool is_add)
{
	Ipv6ctEntry entry;
	nat_table_entry rule;

	if (socksv5_info->ul_in.ip_type == IPA_IP_v6) {
		entry.m_srcAddr = Ipv6IpAddress(socksv5_info->ul_in.ipv6_src, false);
		entry.m_dstAddr = Ipv6IpAddress(socksv5_info->ul_in.ipv6_dst, false);
		entry.m_srcPort = socksv5_info->ul_in.src_port;
		entry.m_dstPort = socksv5_info->ul_in.dst_port;
		entry.m_protocol = IPACM_FIREWALL_IPPROTO_TCP;
		entry.m_ucp = true;
		entry.m_s = true;
		entry.m_uc_activation_index = (uint16_t) socksv5_info->ul_in.index;
		entry.isSocksV5 = true;
		if (is_add)
			ipv6ct_inst->AddEntry(entry);
		else
			ipv6ct_inst->DeleteEntry(entry);
	}

	if (socksv5_info->dl_in.ip_type == IPA_IP_v6) {
		entry.m_srcAddr = Ipv6IpAddress(socksv5_info->dl_in.ipv6_src, false);
		entry.m_dstAddr = Ipv6IpAddress(socksv5_info->dl_in.ipv6_dst, false);
		entry.m_srcPort = socksv5_info->dl_in.src_port;
		entry.m_dstPort = socksv5_info->dl_in.dst_port;
		entry.m_protocol = IPACM_FIREWALL_IPPROTO_TCP;
		entry.m_ucp = true;
		entry.m_s = true;
		entry.m_uc_activation_index = (uint16_t) socksv5_info->dl_in.index;
		entry.isSocksV5 = true;
		if (is_add)
			ipv6ct_inst->AddEntry(entry);
		else
			ipv6ct_inst->DeleteEntry(entry);
	}
	else
	{
		/* post IPA_ROUTE_ADD_VLAN_PDN_EVENT*/
		PostRouteAddVlanPdn(socksv5_info->dl_in.ipv4_dst);
		/* construct v4 nat */
		memset(&rule, 0, sizeof(rule));
		rule.private_ip = socksv5_info->dl_in.ipv4_dst;
		rule.private_port = socksv5_info->dl_in.dst_port;
		rule.target_ip = socksv5_info->dl_in.ipv4_src;
		rule.target_port = socksv5_info->dl_in.src_port;
		rule.public_ip = socksv5_info->dl_in.ipv4_dst;
		rule.public_port = socksv5_info->dl_in.dst_port;
		rule.protocol = IPACM_FIREWALL_IPPROTO_TCP;
		rule.enabled = true;
		if (is_add) {
			/* clean the existing NAT entry */
			nat_inst->DeleteEntry(&rule);
			/* construct the DL nat socksv5 rule */
			rule.uc_activation_index = (uint16_t) socksv5_info->dl_in.index;
			rule.s = true;
			rule.ucp = true;
			rule.src_only = false;
			rule.dst_only = true;
			nat_inst->AddEntry(&rule, true);

			/* construct the UL nat socksv5 rule */
			rule.uc_activation_index = 0;
			rule.s = false;
			rule.ucp = false;
			rule.dst_only = false;
			rule.src_only = true;
			nat_inst->AddEntry(&rule, true);
		}
		else
		{
			/* delete DL nat socksv5 rule */
			rule.uc_activation_index = (uint16_t) socksv5_info->dl_in.index;
			rule.s = true;
			rule.ucp = true;
			rule.src_only = false;
			rule.dst_only = true;
			nat_inst->DeleteEntry(&rule);
			/* delete UL nat socksv5 rule */
			rule.uc_activation_index = 0;
			rule.s = false;
			rule.ucp = false;
			rule.dst_only = false;
			rule.src_only = true;
			nat_inst->DeleteEntry(&rule);
		}
	}
	IPACM_LOG(IPACM_LOG_DEBUG, "return\n");
}

void IPACM_ConntrackListener::PostRouteAddVlanPdn(uint32_t public_ip)
{
	int pdn_idx = 0, vlan_idx = 0;
	ipacm_cmd_q_data evt_data;
	ipacm_event_route_vlan *vlan_data = NULL ;
	ipacm_event_vlan_pdn data;
	rmnet_mux_id_info info;

	for(pdn_idx = 0; pdn_idx < IPA_MAX_NUM_HW_PDNS; pdn_idx++)
	{
		/* check if we already got vlan_pdn_up event for this ip */
		if(vlan_pdns[pdn_idx].public_ip == public_ip)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "vlan pdn already up for pdn_idx %d\n", pdn_idx);
			iptodot("ip", public_ip);
			return;
		}
	}
	if((pdn_idx >= IPA_MAX_NUM_HW_PDNS) && (num_vlan_pdns >= IPA_MAX_NUM_HW_PDNS))
	{
		iptodot("pdn ip", public_ip);
		IPACM_LOG(IPACM_LOG_ERR, "can't add more PDN, already got max %d \n", num_vlan_pdns);
		return;
	}

	/* create PDN tbl first */
	info.ipv4_addr = public_ip;
	/* query qmuxd mapping*/
	if ( IPACM_Iface::ipacmcfg->query_mux_id(&info) == IPACM_SUCCESS)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, " Find the ipv4 0x%X map to muxd %d\n", public_ip, info.mux_id);
		data.iptype = IPA_IP_v4;
		data.VlanID = 0;
		data.mux_id = info.mux_id;
		data.ipv4_addr = public_ip;
		HandleVlanUp(&data);
	}
	else
	{
		IPACM_LOG(IPACM_LOG_ERR, "failed to find qqmuxd and HandleVlanUp for 0x%X\n", public_ip);
	}

	evt_data.event = IPA_ROUTE_ADD_VLAN_PDN_EVENT;
	vlan_data = (ipacm_event_route_vlan *)malloc(sizeof(ipacm_event_route_vlan));
	if(!vlan_data)
	{
		IPACM_LOG(IPACM_LOG_ERR, "couldn't allocate memory for new vlan pdn event\n");
		return;
	}
	memset(vlan_data, 0, sizeof(ipacm_event_route_vlan));
	vlan_data->iptype = IPA_IP_v4;
	vlan_data->wan_ipv4_addr = public_ip;
	evt_data.evt_data = vlan_data;
	IPACM_LOG(IPACM_LOG_DEBUG,"sending IPA_ROUTE_ADD_VLAN_PDN_EVENT vlan id %d, iptype %d,\n",
		vlan_data->VlanID,
		vlan_data->iptype);
	iptodot("pdn ip", public_ip);

	IPACM_EvtDispatcher::PostEvt(&evt_data);
}

void IPACM_ConntrackListener::PostSocksv5Ready(ipa_socksv5_msg* data_evt_conn)
{
	ipacm_cmd_q_data evt_data;
	ipa_socksv5_msg *data_event_conn = NULL;

	data_event_conn = (ipa_socksv5_msg *)malloc(sizeof(ipa_socksv5_msg));
	if(data_event_conn == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "unable to allocate memory for event_wlan data_event_conn\n");
		return;
	}
	memcpy(data_event_conn, data_evt_conn, sizeof(ipa_socksv5_msg));
	evt_data.event = IPA_HANDLE_SOCKSv5_READY;
	evt_data.evt_data = data_event_conn;
	/* finish command queue */
	IPACM_LOG(IPACM_LOG_INFO, "Posting IPA_HANDLE_SOCKSv5_Ready event:%d\n", evt_data.event);
	IPACM_EvtDispatcher::PostEvt(&evt_data);
}
#endif //defined(FEATURE_SOCKSv5) && defined (IPA_SOCKV5_EVENT_MAX)

bool IPACM_ConntrackListener::AddIface(
   nat_table_entry *rule, bool *isTempEntry, bool IsVlanUp,
   uint8_t ip_pass_enable, uint32_t ip_pass_dummy_ip, uint8_t ip_pass_skip_nat)
{
	int cnt;

	*isTempEntry = false;

	/* WA to not to add NAT entries for embedded connections in IP Passthrough mode.
	 * Keep it enabled till original DNAT issue is fixed in SW.
	 */
#ifndef FEATURE_IPPASS_WA
	/* Special handling for Passthrough IP. */
	if (ip_pass_enable)
	{
		if (rule->private_ip == ip_pass_dummy_ip)
		{
			IPACM_LOG(IPACM_LOG_DEBUG,"In Passthrough mode and entry matched with Wan IP (0x%x)\n",
				rule->private_ip);
			return true;
		}
	}
#endif

	if (nat_inst == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Nat instance is NULL, unable to check ALG\n");
		return false;
	}

	/* Handle ALG port traffic */
	if(nat_inst->isAlgPort(rule->protocol, rule->private_port) ||
		 nat_inst->isAlgPort(rule->protocol, rule->target_port)) {

		/* Special handling for Passthrough IP. */
		if (ip_pass_enable)
		{
			if (ip_pass_skip_nat)
			{
				/* In passthrough mode, dummy NAT is same as regular NAT. But add them as regular
				 * NAT entries to be more specific.
				 */
				IPACM_LOG(IPACM_LOG_DEBUG, "Allow ALG entries to be added to HW when NAT is skipped.\n");
				return true;
			}
			else
			{
				/* Cannot add dummy NAT entries for ALG packets in Passthrough mode.
				 * If we add dummy NAT entries, all packets will be forwarded to passthrough
				 * client because of destination route.
				 */
				IPACM_LOG(IPACM_LOG_DEBUG, "Do not add dummy NAT entries for ALG packets in passthrough mode.\n");
				return false;
			}
		}

		IPACM_LOG(IPACM_LOG_DEBUG, "ALG port connection, prot=%u, private_port=%u, target_port=%u\n",
			rule->protocol, rule->private_port, rule->target_port);

		if (isStaMode) {
			IPACM_LOG(IPACM_LOG_DEBUG,"ALG port in STA mode, ignore the event\n");
			return false;
		}

		if (!rule->dst_nat) {
			IPACM_LOG(IPACM_LOG_DEBUG,"ALG port with src NAT event, ignore it\n");
			return false;
		}

		IPACM_LOG(IPACM_LOG_DEBUG,"Install dummy NAT rule for ALG port DL flow public_ip=%u public_port=%u\n",
			rule->public_ip, rule->public_port);

		/* Ignoring Dummy NAT entry for ALG traffic */
		if (IPACM_Iface::ipacmcfg->GetIPAVer() >= IPA_HW_v5_5) {
			return false;
		} else {
			rule->private_ip = rule->public_ip;
			rule->private_port = rule->public_port;
			return true;
		}
	}

	/* check whether nat iface or not */
	for (cnt = 0; cnt < MAX_IFACE_ADDRESS; cnt++)
	{
		if (nat_clients[cnt].nat_iface_ipv4_addr != 0)
		{
			if (rule->private_ip == nat_clients[cnt].nat_iface_ipv4_addr ||
				rule->target_ip == nat_clients[cnt].nat_iface_ipv4_addr)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "matched nat_clients[%d].nat_iface_ipv4_addr\n", cnt);
				iptodot("AddIface(): Nat entry match with ip addr",
					nat_clients[cnt].nat_iface_ipv4_addr);
				return true;
			}
		}
	}

	/* In Passthrough mode, cannot add dummy NAT entries. */
	if (!isStaMode && !ip_pass_enable)
	{
		/* check whether non nat iface or not, on Non Nat iface
		   add dummy rule by copying public ip to private ip */
		for (cnt = 0; cnt < MAX_IFACE_ADDRESS; cnt++)
		{
			if (nonnat_iface_ipv4_addr[cnt] != 0)
			{
				if (rule->private_ip == nonnat_iface_ipv4_addr[cnt] ||
					rule->target_ip == nonnat_iface_ipv4_addr[cnt])
				{
					IPACM_LOG(IPACM_LOG_INFO, "matched non_nat_iface_ipv4_addr entry(%d)\n", cnt);
					iptodot("AddIface(): Non Nat entry match with ip addr",
							nonnat_iface_ipv4_addr[cnt]);

					/* Ignoring Dummy NAT entry for non nat ifaces */
					if (IPACM_Iface::ipacmcfg->GetIPAVer() >= IPA_HW_v5_5) {
						return false;
					} else {
						rule->private_ip = rule->public_ip;
						rule->private_port = rule->public_port;
						return true;
					}
				}
			}
		}
		IPACM_LOG(IPACM_LOG_INFO, "Not mtaching with non-nat ifaces\n");
	}
	else
		IPACM_LOG(IPACM_LOG_INFO, "In STA mode, don't compare against non nat ifaces\n");

	if(pConfig == NULL)
	{
		pConfig = IPACM_Config::GetInstance();
		if(pConfig == NULL)
		{
			IPACM_LOG(IPACM_LOG_INFO, "Unable to get Config instance\n");
			return false;
		}
	}

	if (pConfig->isPrivateSubnet(rule->private_ip) ||
		pConfig->isPrivateSubnet(rule->target_ip))
	{
		IPACM_LOG(IPACM_LOG_DEBUG,"Matching with Private subnet\n");
		*isTempEntry = true;
		return true;
	}

	return false;
}

int IPACM_ConntrackListener::AddORDeleteNatEntry(const nat_entry_bundle *input, bool *sendVlanEvent)
{
	u_int8_t tcp_state;
	u_int64_t pkt_count = 0;

	if (nat_inst == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Nat instance is NULL, unable to add or delete\n");
		return IPACM_FAILURE;
	}
#ifdef FEATURE_VLAN_MPDN
	if(!sendVlanEvent)
	{
		IPACM_LOG(IPACM_LOG_ERR, "sendVlanEvent is NULL\n");
		return IPACM_FAILURE;
	}
#endif

	IPACM_LOG(IPACM_LOG_DEBUG, "Below Nat Entry will either be added or deleted\n");
	iptodot("AddORDeleteNatEntry(): target ip or dst ip",
			input->rule->target_ip);
	IPACM_LOG(IPACM_LOG_DEBUG,"target port or dst port: 0x%x Decimal:%d\n",
			 input->rule->target_port, input->rule->target_port);
	iptodot("AddORDeleteNatEntry(): private ip or src ip",
			input->rule->private_ip);
	IPACM_LOG(IPACM_LOG_DEBUG,"private port or src port: 0x%x, Decimal:%d\n",
			 input->rule->private_port, input->rule->private_port);
	IPACM_LOG(IPACM_LOG_DEBUG,"public port or reply dst port: 0x%x, Decimal:%d\n",
			 input->rule->public_port, input->rule->public_port);
	IPACM_LOG(IPACM_LOG_DEBUG,"Protocol: %d, destination nat flag: %d\n",
			 input->rule->protocol, input->rule->dst_nat);
#ifdef FEATURE_VLAN_MPDN
	IPACM_LOG(IPACM_LOG_DEBUG,"isVlan %d, IsVlanUp %d\n", input->isVlan, input->IsVlanUp);
#endif

	pkt_count = nfct_get_attr_u64(input->ct, ATTR_ORIG_COUNTER_PACKETS) +
				nfct_get_attr_u64(input->ct, ATTR_REPL_COUNTER_PACKETS);

	if (IPPROTO_TCP == input->rule->protocol)
	{
		tcp_state = nfct_get_attr_u8(input->ct, ATTR_TCP_STATE);
		if (TCP_CONNTRACK_FIN_WAIT == tcp_state ||
				   TCP_CONNTRACK_CLOSE == tcp_state ||
				   input->type == NFCT_T_DESTROY)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "TCP state (TCP_CONNTRACK_FIN_WAIT or TCP_CONNTRACK_CLOSE) (%d) "
					 "or type NFCT_T_DESTROY(%d)\n", tcp_state, input->type);

			nat_inst->DeleteEntry(input->rule);
			nat_inst->DeleteTempEntry(input->rule);
		}
		else if ((TCP_CONNTRACK_ESTABLISHED == tcp_state) &&
                    (((pkt_threshld != 0) && (pkt_count >= pkt_threshld)) ||
                    (pkt_threshld == 0)))
		{
			IPACM_LOG(IPACM_LOG_DEBUG,"TCP state TCP_CONNTRACK_ESTABLISHED(%d)\n", tcp_state);
#ifdef FEATURE_VLAN_MPDN
			if(input->isVlan)
			{
				if(!input->IsVlanUp)
				{
					IPACM_LOG(IPACM_LOG_INFO, "Send VLAN WAN UP event\n");
					*sendVlanEvent = true;
					IPACM_LOG(IPACM_LOG_DEBUG, "vlan Wan is not up, cache connections\n");
					nat_inst->CacheEntry(input->rule);
				}
				else if(input->isTempEntry)
				{
					IPACM_LOG(IPACM_LOG_INFO, "TCP: adding temp for vlan\n");
					nat_inst->AddTempEntry(input->rule);
				}
				else
				{
					IPACM_LOG(IPACM_LOG_DEBUG,"TCP: adding entry for vlan\n");
					nat_inst->AddEntry(input->rule);
				}
			} else
#endif
			if (!WanUp)
			{
				IPACM_LOG(IPACM_LOG_INFO, "Wan is not up, cache connections\n");
				nat_inst->CacheEntry(input->rule);
			}
			else if (input->isTempEntry)
			{
				nat_inst->AddTempEntry(input->rule);
			}
			else
			{
				nat_inst->AddEntry(input->rule);
			}
		}
		else
		{
			IPACM_LOG(IPACM_LOG_DEBUG,"Ignore tcp state: %d and type: %d\n",
					 tcp_state, input->type);
		}

	}
	else if (IPPROTO_UDP == input->rule->protocol)
	{
		if (((NFCT_T_NEW == input->type || NFCT_T_UPDATE == input->type)
			&& (pkt_threshld == 0)) ||
			((pkt_threshld != 0) && (pkt_count >= pkt_threshld)
			&& (NFCT_T_UPDATE == input->type)))
		{
			IPACM_LOG(IPACM_LOG_DEBUG,"New UDP connection at time %ld\n", time(NULL));
#ifdef FEATURE_VLAN_MPDN
			if(input->isVlan)
			{
				if(!input->IsVlanUp)
				{
					IPACM_LOG(IPACM_LOG_INFO, "Send VLAN WAN UP event\n");
					*sendVlanEvent = true;
					IPACM_LOG(IPACM_LOG_DEBUG, "vlan Wan is not up, cache connections\n");
					nat_inst->CacheEntry(input->rule);
				}
				else if(input->isTempEntry)
				{
					IPACM_LOG(IPACM_LOG_INFO, "UDP: adding temp for vlan\n");
					nat_inst->AddTempEntry(input->rule);
				}
				else
				{
					IPACM_LOG(IPACM_LOG_DEBUG,"UDP: adding entry for vlan\n");
					nat_inst->AddEntry(input->rule);
				}
			}
			else
#endif
			if (!WanUp)
			{
				IPACM_LOG(IPACM_LOG_INFO, "Wan is not up, cache connections\n");
				nat_inst->CacheEntry(input->rule);
			}
			else if (input->isTempEntry)
			{
				nat_inst->AddTempEntry(input->rule);
			}
			else
			{
				nat_inst->AddEntry(input->rule);
			}
		}
		else if (NFCT_T_DESTROY == input->type)
		{
			IPACM_LOG(IPACM_LOG_DEBUG,"UDP connection close at time %ld\n", time(NULL));
			nat_inst->DeleteEntry(input->rule);
			nat_inst->DeleteTempEntry(input->rule);
		}
		else
		{
			IPACM_LOG(IPACM_LOG_DEBUG,"Ignore udp, count: %" PRIu64 " and type: %d\n",
				pkt_count, input->type);
		}
	}

	return IPACM_SUCCESS;
}

int IPACM_ConntrackListener::AddORDeleteNatEntry_v6(const ipacm_ct_evt_data* evt_data,
	const NatEntryBase& entry, bool isTempEntry, bool *sendVlanEvent)
{

	if(!sendVlanEvent)
	{
		IPACM_LOG(IPACM_LOG_ERR, "sendVlanEvent is NULL\n");
		return IPACM_FAILURE;
	}

	uint64_t pkt_count = nfct_get_attr_u64(evt_data->ct, ATTR_ORIG_COUNTER_PACKETS) +
		nfct_get_attr_u64(evt_data->ct, ATTR_REPL_COUNTER_PACKETS);

	if (IPPROTO_TCP == entry.m_protocol)
	{
		uint8_t tcp_state = nfct_get_attr_u8(evt_data->ct, ATTR_TCP_STATE);
		if (TCP_CONNTRACK_ESTABLISHED == tcp_state && pkt_count >= pkt_threshld)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "TCP state TCP_CONNTRACK_ESTABLISHED(%d)\n", tcp_state);

#ifdef FEATURE_VLAN_MPDN
			/* Handle VLAN Scenarios */
			if(entry.isVlan)
			{
				if (!entry.IsVlanUp)
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "Wan is not up, cache connections\n");
					*sendVlanEvent = true;
					ipv6ct_inst->CacheEntry(entry);
				}
				else if (isTempEntry)
				{
					ipv6ct_inst->AddTempEntry(entry);
				}
				else
				{
					ipv6ct_inst->AddEntry(entry);
				}
			} else
#endif
			/* Non Vlan Scenario */
			{
				if (!WanUp_v6)
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "Wan is not up, cache connections\n");
					ipv6ct_inst->CacheEntry(entry);
				}
				else if (isTempEntry)
				{
					ipv6ct_inst->AddTempEntry(entry);
				}
				else
				{
					ipv6ct_inst->AddEntry(entry);
				}
			}
		}
		else if (TCP_CONNTRACK_FIN_WAIT == tcp_state || evt_data->type == NFCT_T_DESTROY)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "TCP state TCP_CONNTRACK_FIN_WAIT(%d) or type NFCT_T_DESTROY(%d)\n", tcp_state, evt_data->type);

			ipv6ct_inst->DeleteEntry(entry);
			ipv6ct_inst->DeleteTempEntry(entry);
		}
		else
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "Ignore tcp state: %d and type: %d\n",
				tcp_state, evt_data->type);
		}

	}
	else if (IPPROTO_UDP == entry.m_protocol)
	{
		if (((NFCT_T_NEW == evt_data->type || NFCT_T_UPDATE == evt_data->type)
			&& (pkt_threshld == 0)) ||
			((pkt_threshld != 0) && (pkt_count >= pkt_threshld)
			&& (NFCT_T_UPDATE == evt_data->type)))
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "New UDP connection at time %ld\n", time(NULL));
#ifdef FEATURE_VLAN_MPDN
			if(entry.isVlan)
			{
				if (!entry.IsVlanUp)
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "Wan is not up, cache connections\n");
					*sendVlanEvent = true;
					ipv6ct_inst->CacheEntry(entry);
				}
				else if (isTempEntry)
				{
					ipv6ct_inst->AddTempEntry(entry);
				}
				else
				{
					ipv6ct_inst->AddEntry(entry);
				}
			} else
#endif
			{
				if (!WanUp_v6)
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "Wan is not up, cache connections\n");
					ipv6ct_inst->CacheEntry(entry);
				}
				else if (isTempEntry)
				{
					ipv6ct_inst->AddTempEntry(entry);
				}
				else
				{
					ipv6ct_inst->AddEntry(entry);
				}
			}
		}
		else if (NFCT_T_DESTROY == evt_data->type)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "UDP connection close at time %ld\n", time(NULL));
			ipv6ct_inst->DeleteEntry(entry);
			ipv6ct_inst->DeleteTempEntry(entry);
		}
	}
	IPACM_LOG(IPACM_LOG_DEBUG, "return\n");
	return IPACM_SUCCESS;
}

void IPACM_ConntrackListener::PopulateTCPorUDPEntry(
	 struct nf_conntrack *ct,
	 uint32_t status,
	 nat_table_entry *rule)
{
	if (IPS_DST_NAT == status)
	{
		IPACM_LOG(IPACM_LOG_DEBUG,"Destination NAT\n");
		rule->dst_nat = true;

		IPACM_LOG(IPACM_LOG_DEBUG,"Parse reply tuple\n");
		rule->target_ip = nfct_get_attr_u32(ct, ATTR_ORIG_IPV4_SRC);
		rule->target_ip = ntohl(rule->target_ip);
		iptodot("PopulateTCPorUDPEntry(): target ip", rule->target_ip);

		/* Retrieve target/dst port */
		rule->target_port = nfct_get_attr_u16(ct, ATTR_ORIG_PORT_SRC);
		rule->target_port = ntohs(rule->target_port);
		if (0 == rule->target_port)
		{
			IPACM_LOG(IPACM_LOG_DEBUG,"unable to retrieve target port\n");
		}

		/* Retrieve public port */
		rule->public_port = nfct_get_attr_u16(ct, ATTR_ORIG_PORT_DST);
		rule->public_port = ntohs(rule->public_port);

		/* Retrieve src/private ip address */
		rule->private_ip = nfct_get_attr_u32(ct, ATTR_REPL_IPV4_SRC);
		rule->private_ip = ntohl(rule->private_ip);
		iptodot("PopulateTCPorUDPEntry(): private ip", rule->private_ip);
		if (0 == rule->private_ip)
		{
			IPACM_LOG(IPACM_LOG_DEBUG,"unable to retrieve private ip address\n");
		}

		/* Retrieve src/private port */
		rule->private_port = nfct_get_attr_u16(ct, ATTR_REPL_PORT_SRC);
		rule->private_port = ntohs(rule->private_port);
		if (0 == rule->private_port)
		{
			IPACM_LOG(IPACM_LOG_DEBUG,"unable to retrieve private port\n");
		}
	}
	else if (IPS_SRC_NAT == status)
	{
		IPACM_LOG(IPACM_LOG_DEBUG,"Source NAT\n");
		rule->dst_nat = false;

		/* Retrieve target/dst ip address */
		IPACM_LOG(IPACM_LOG_DEBUG,"Parse source tuple\n");
		rule->target_ip = nfct_get_attr_u32(ct, ATTR_ORIG_IPV4_DST);
		rule->target_ip = ntohl(rule->target_ip);
		iptodot("PopulateTCPorUDPEntry(): target ip", rule->target_ip);
		if (0 == rule->target_ip)
		{
			IPACM_LOG(IPACM_LOG_DEBUG,"unable to retrieve target ip address\n");
		}
		/* Retrieve target/dst port */
		rule->target_port = nfct_get_attr_u16(ct, ATTR_ORIG_PORT_DST);
		rule->target_port = ntohs(rule->target_port);
		if (0 == rule->target_port)
		{
			IPACM_LOG(IPACM_LOG_DEBUG,"unable to retrieve target port\n");
		}

		/* Retrieve public port */
		rule->public_port = nfct_get_attr_u16(ct, ATTR_REPL_PORT_DST);
		rule->public_port = ntohs(rule->public_port);
		if (0 == rule->public_port)
		{
			IPACM_LOG(IPACM_LOG_DEBUG,"unable to retrieve public port\n");
		}

		/* Retrieve src/private ip address */
		rule->private_ip = nfct_get_attr_u32(ct, ATTR_ORIG_IPV4_SRC);
		rule->private_ip = ntohl(rule->private_ip);
		iptodot("PopulateTCPorUDPEntry(): private ip", rule->private_ip);
		if (0 == rule->private_ip)
		{
			IPACM_LOG(IPACM_LOG_DEBUG,"unable to retrieve private ip address\n");
		}

		/* Retrieve src/private port */
		rule->private_port = nfct_get_attr_u16(ct, ATTR_ORIG_PORT_SRC);
		rule->private_port = ntohs(rule->private_port);
		if (0 == rule->private_port)
		{
			IPACM_LOG(IPACM_LOG_DEBUG,"unable to retrieve private port\n");
		}
	}

	return;
}

#ifdef CT_OPT
void IPACM_ConntrackListener::HandleLan2Lan(struct nf_conntrack *ct,
	enum nf_conntrack_msg_type type,
	 nat_table_entry *rule)
{
	ipacm_event_connection lan2lan_conn = { 0 };

	if (p_lan2lan == NULL)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Lan2Lan Instance is null\n");
		return;
	}

	lan2lan_conn.iptype = IPA_IP_v4;
	lan2lan_conn.src_ipv4_addr = orig_src_ip;
	lan2lan_conn.dst_ipv4_addr = orig_dst_ip;

	if (((IPPROTO_UDP == rule->protocol) && (NFCT_T_NEW == type)) ||
		((IPPROTO_TCP == rule->protocol) && (nfct_get_attr_u8(ct, ATTR_TCP_STATE) == TCP_CONNTRACK_ESTABLISHED)))
	{
		p_lan2lan->handle_new_connection(&lan2lan_conn);
	}
	else if ((IPPROTO_UDP == rule->protocol && NFCT_T_DESTROY == type) ||
			   (IPPROTO_TCP == rule->protocol &&
				nfct_get_attr_u8(ct, ATTR_TCP_STATE) == TCP_CONNTRACK_FIN_WAIT))
	{
		p_lan2lan->handle_del_connection(&lan2lan_conn);
	}
}
#endif

void IPACM_ConntrackListener::CheckSTAClient(
   const nat_table_entry *rule, bool *isTempEntry)
{
	int nCnt;

	/* Check whether target is in STA client list or not if not ignore the connection */
	if (!isStaMode || !StaClntCnt)
	{
		return;
	}

	for (nCnt = 0; nCnt < MAX_STA_CLNT_IFACES; ++nCnt)
	{
		if (sta_clnt_ipv4_addr[nCnt])
		{
			break;
		}
	}

	if (nCnt == MAX_STA_CLNT_IFACES)
	{
		IPACM_LOG(IPACM_LOG_ERR, "The STA client IP addresses collection is inconsistent with STA client counter\n");
		return;
	}

	if ((sta_clnt_ipv4_addr[nCnt] & STA_CLNT_SUBNET_MASK) != (rule->target_ip & STA_CLNT_SUBNET_MASK))
	{
		IPACM_LOG(IPACM_LOG_DEBUG,"STA client subnet mask not matching\n");
		return;
	}

	IPACM_LOG(IPACM_LOG_DEBUG,"StaClntCnt %d\n", StaClntCnt);
	for (; nCnt < MAX_STA_CLNT_IFACES; ++nCnt)
	{
		if (!sta_clnt_ipv4_addr[nCnt])
		{
			continue;
		}

		IPACM_LOG(IPACM_LOG_DEBUG,"Comparing trgt_ip 0x%x with sta clnt ip: 0x%x\n", rule->target_ip, sta_clnt_ipv4_addr[nCnt]);
		if (rule->target_ip == sta_clnt_ipv4_addr[nCnt])
		{
			IPACM_LOG(IPACM_LOG_DEBUG,"Match index %d\n", nCnt);
			return;
		}
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "Not matching with STA Clnt Ip Addrs 0x%x\n", rule->target_ip);
	*isTempEntry = true;
}

void IPACM_ConntrackListener::CheckSTAClient_v6(const NatEntryBase& entry, bool& isTempEntry)
{
	if (!isStaMode || !StaClntCnt_v6)
	{
		return;
	}

	int i;
	for (i = 0; i < MAX_STA_CLNT_IFACES; ++i)
	{
		if (sta_clnt_ipv6_addr[i].Valid())
		{
			break;
		}
	}

	if (i == MAX_STA_CLNT_IFACES)
	{
		IPACM_LOG(IPACM_LOG_ERR, "The STA client IP addresses collection is inconsistent with STA client counter\n");
		return;
	}

	const IpAddress& target_ip = entry.GetTargetIp();
	if (!target_ip.IsSameSubnet(sta_clnt_ipv6_addr[i]))
	{
		IPACM_LOG(IPACM_LOG_DEBUG,"Not STA client\n");
		return;
	}

	if (sta_clnt_ipv6_addr.Find(target_ip) != NULL)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "The target is in STA client list\n");
		return;
	}

	entry.GetTargetIp().DebugDump("Not matching with STA Clnt Ip Addrs");
	isTempEntry = true;
	IPACM_LOG(IPACM_LOG_DEBUG, "return\n");
}

/* conntrack send in host order and ipa expects in host order */
void IPACM_ConntrackListener::ProcessTCPorUDPMsg(
	 struct nf_conntrack *ct,
	 enum nf_conntrack_msg_type type,
	 u_int8_t l4proto)
{
	 nat_table_entry rule;
	 uint32_t status = 0;
	 uint32_t orig_src_ip, orig_dst_ip;
#ifdef FEATURE_VLAN_MPDN
	 uint32_t public_ip;
	 uint32_t repl_src_ip, repl_dst_ip;
	 bool SendVlanEvent = false;
	 uint16_t VlanID = 0;
	 bool embedded_vlan = false;
#endif
	 bool isAdd = false;
	 uint8_t ip_pass_enable = ip_pass_enable_default_pdn;
	 uint32_t ip_pass_dummy_ip = ip_pass_dummy_ip_default_pdn;
	 uint8_t ip_pass_skip_nat = ip_pass_skip_nat_default_pdn;
	 nat_entry_bundle nat_entry;
	 nat_entry.isTempEntry = false;
	 nat_entry.ct = ct;
	 nat_entry.type = type;
#ifdef FEATURE_VLAN_MPDN
	 nat_entry.isVlan = false;
	 nat_entry.IsVlanUp = false;
	 int vlan_idx = 0;
	 int i = 0;
#endif

 	 memset(&rule, 0, sizeof(rule));
	 IPACM_LOG(IPACM_LOG_DEBUG, "Received type:%d with proto:%d\n", type, l4proto);
	 status = nfct_get_attr_u32(ct, ATTR_STATUS);

	 /* Retrieve Protocol */
	 rule.protocol = nfct_get_attr_u8(ct, ATTR_REPL_L4PROTO);

	 orig_src_ip = nfct_get_attr_u32(ct, ATTR_ORIG_IPV4_SRC);
	 orig_src_ip = ntohl(orig_src_ip);
	 if(orig_src_ip == 0)
	 {
		 IPACM_LOG(IPACM_LOG_ERR, "unable to retrieve orig src ip address\n");
		 return;
	 }

	 orig_dst_ip = nfct_get_attr_u32(ct, ATTR_ORIG_IPV4_DST);
	 orig_dst_ip = ntohl(orig_dst_ip);
	 if(orig_dst_ip == 0)
	 {
		 IPACM_LOG(IPACM_LOG_ERR, "unable to retrieve orig dst ip address\n");
		 return;
	 }
#ifdef FEATURE_VLAN_MPDN
	 repl_src_ip = nfct_get_attr_u32(ct, ATTR_REPL_IPV4_SRC);
	 repl_src_ip = ntohl(repl_src_ip);
	 if(repl_src_ip == 0)
	 {
		 IPACM_LOG(IPACM_LOG_ERR, "unable to retrieve repl src ip address\n");
		 return;
	 }

	 repl_dst_ip = nfct_get_attr_u32(ct, ATTR_REPL_IPV4_DST);
	 repl_dst_ip = ntohl(repl_dst_ip);
	 if(repl_dst_ip == 0)
	 {
		 IPACM_LOG(IPACM_LOG_ERR, "unable to retrieve repl dst ip address\n");
		 return;
	 }
#endif

	 if(IPS_DST_NAT & status)
	 {
		 status = IPS_DST_NAT;
#ifdef FEATURE_VLAN_MPDN
		 nat_entry.isVlan = IsVlanIPv4(repl_src_ip, &VlanID);
		 if(nat_entry.isVlan)
		 {
			nat_entry.IsVlanUp = false;
			for(i = 0; i < IPA_MAX_NUM_HW_PDNS; i++)
			{
				/* check if we already got vlan_pdn_up event for this ip */
				if(vlan_pdns[i].public_ip == orig_dst_ip)
				{
					for(vlan_idx = 0; vlan_idx < IPA_MAX_NUM_HW_PDNS; vlan_idx++)
					{
						if(VlanID == vlan_pdns[i].associated_VIDs[vlan_idx])
						{
							IPACM_LOG(IPACM_LOG_DEBUG, "DST_NAT: vlan pdn already up for \n");
							iptodot("ip", orig_dst_ip);
							nat_entry.IsVlanUp = true;
							ip_pass_enable = vlan_pdns[i].ip_pass_enable;
							ip_pass_dummy_ip = vlan_pdns[i].ip_pass_dummy_ip;
							ip_pass_skip_nat = vlan_pdns[i].ip_pass_skip_nat;
							break;
						}
					}
				}
			}
			if((i >= IPA_MAX_NUM_HW_PDNS) && (num_vlan_pdns >= IPA_MAX_NUM_HW_PDNS) && (!nat_entry.IsVlanUp))
			{
				iptodot("vlan client ip", repl_src_ip);
				iptodot("pdn ip",orig_dst_ip)
				IPACM_LOG(IPACM_LOG_INFO, "src NAT: can't add more PDN, clientIP: 0x%x, pdnIp: 0x%x\n", repl_src_ip, orig_dst_ip);
				return;
			}
			iptodot("vlan client ip", repl_src_ip);
			iptodot("pdn ip", orig_dst_ip);
			IPACM_LOG(IPACM_LOG_INFO, "IsVlanUp 0x%x, clientIP: 0x%x, pdnIp: 0x%x\n", nat_entry.IsVlanUp, repl_src_ip, orig_dst_ip);
		}
		public_ip = orig_dst_ip;
#endif
	 }
	 else if(IPS_SRC_NAT & status)
	 {
		status = IPS_SRC_NAT;
#ifdef FEATURE_VLAN_MPDN
		nat_entry.isVlan = IsVlanIPv4(orig_src_ip, &VlanID);
		if(nat_entry.isVlan)
		 {
			nat_entry.IsVlanUp = false;
			for(i = 0; i < IPA_MAX_NUM_HW_PDNS; i++)
			{
				/* check if we already got vlan_pdn_up event for this ip */
				if(vlan_pdns[i].public_ip == repl_dst_ip)
				{
					for(vlan_idx = 0; vlan_idx < IPA_MAX_NUM_HW_PDNS; vlan_idx++)
					{
						if(VlanID == vlan_pdns[i].associated_VIDs[vlan_idx])
						{
							IPACM_LOG(IPACM_LOG_DEBUG, "SRC_NAT: vlan pdn already up for \n");
							iptodot("ip", repl_dst_ip);
							nat_entry.IsVlanUp = true;
							ip_pass_enable = vlan_pdns[i].ip_pass_enable;
							ip_pass_dummy_ip = vlan_pdns[i].ip_pass_dummy_ip;
							ip_pass_skip_nat = vlan_pdns[i].ip_pass_skip_nat;
							break;
						}
					}
				}
			}

			if((i >= IPA_MAX_NUM_HW_PDNS) && (num_vlan_pdns >= IPA_MAX_NUM_HW_PDNS) && (!nat_entry.IsVlanUp))
			{
				iptodot("vlan client ip", orig_src_ip);
				iptodot("pdn ip",repl_dst_ip);
				IPACM_LOG(IPACM_LOG_INFO, "dst NAT: can't add more PDN, clientIP: 0x%x, pdnIp: 0x%x\n", orig_src_ip, repl_dst_ip);
				return;
			}
			iptodot("vlan client ip ", orig_src_ip);
			iptodot("pdn ip ", repl_dst_ip)
			IPACM_LOG(IPACM_LOG_INFO, "IsVlanUp 0x%x, clientIP: 0x%x, pdnIp: 0x%x\n", nat_entry.IsVlanUp, orig_src_ip, repl_dst_ip);
		}
		public_ip = repl_dst_ip;
#endif
	 }
	 else
	 {
		IPACM_LOG(IPACM_LOG_DEBUG,"Neither Destination nor Source nat flag Set\n");

		if(orig_src_ip == wan_ipaddr)
		{
			IPACM_LOG(IPACM_LOG_DEBUG,"orig src ip:0x%x equal to wan ip\n",orig_src_ip);
			status = IPS_SRC_NAT;
#ifdef FEATURE_VLAN_MPDN
			/* For IPPT case, need check if it's vlan on default pdn */
			public_ip = wan_ipaddr;
			embedded_vlan = true;
			nat_entry.isVlan = IsVlanIPv4(orig_src_ip, &VlanID);
			if (nat_entry.isVlan)
				nat_entry.IsVlanUp = true;
			for(i = 0; i < IPA_MAX_NUM_HW_PDNS; i++)
			{
				if(orig_src_ip == vlan_pdns[i].public_ip)
				{
					if (vlan_pdns[i].ip_pass_enable)
					{
						ip_pass_enable = vlan_pdns[i].ip_pass_enable;
						IPACM_LOG(IPACM_LOG_DEBUG, "ip_pass_enable %d\n",ip_pass_enable);
						break;
					}
				}
			}
#endif
		}
		else if(orig_dst_ip == wan_ipaddr)
		{
			IPACM_LOG(IPACM_LOG_DEBUG,"orig Dst IP:0x%x equal to wan ip\n",orig_dst_ip);
			status = IPS_DST_NAT;
#ifdef FEATURE_VLAN_MPDN
			/* For IPPT case, need check if it's vlan on default pdn */
			public_ip = wan_ipaddr;
			embedded_vlan = true;
			nat_entry.isVlan = IsVlanIPv4(orig_dst_ip, &VlanID);
			if (nat_entry.isVlan)
				nat_entry.IsVlanUp = true;
			for(i = 0; i < IPA_MAX_NUM_HW_PDNS; i++)
			{
				if(orig_dst_ip == vlan_pdns[i].public_ip)
				{
					if (vlan_pdns[i].ip_pass_enable)
					{
						ip_pass_enable = vlan_pdns[i].ip_pass_enable;
						IPACM_LOG(IPACM_LOG_DEBUG, "ip_pass_enable %d\n",ip_pass_enable);
						break;
					}
				}
			}
#endif
		}
		else
		{
#ifdef FEATURE_VLAN_MPDN
			status = 0;
			/* Slot 0 may hold a WLAN STA PDN (mux_id==0) that is distinct
			 * from wan_ipaddr (e.g. wlan0/STA1 when wlan1/STA2 is the last
			 * tracked WAN). In that case scan from 0; otherwise keep the
			 * legacy start of 1 so WWAN-only paths are unaffected. */
			int pdn_scan_start = (vlan_pdns[0].public_ip != 0 &&
					vlan_pdns[0].public_ip != wan_ipaddr) ? 0 : 1;
			for(i = pdn_scan_start; i < IPA_MAX_NUM_HW_PDNS; i++)
			{
				/* check if we already got vlan_pdn_up event for this ip */
				if(vlan_pdns[i].public_ip == orig_src_ip)
				{
					IPACM_LOG(IPACM_LOG_DEBUG,"orig src ip:0x%x equal to vlan wan ip\n", orig_src_ip);
					status = IPS_SRC_NAT;
					public_ip = orig_src_ip;
					embedded_vlan = true;
					/* In case of IP Passthrough enabled, connection can belong to tethered client. */
					if (vlan_pdns[i].ip_pass_enable)
						nat_entry.isVlan = IsVlanIPv4(orig_src_ip, &VlanID);
					if (nat_entry.isVlan)
						nat_entry.IsVlanUp = true;
					ip_pass_enable = vlan_pdns[i].ip_pass_enable;
					break;
				}
				else if(vlan_pdns[i].public_ip == orig_dst_ip)
				{
					IPACM_LOG(IPACM_LOG_DEBUG,"orig Dst IP:0x%x equal to wan ip\n", orig_dst_ip);
					status = IPS_DST_NAT;
					public_ip = orig_dst_ip;
					embedded_vlan = true;
					/* In case of IP Passthrough enabled, connection can belong to tethered client. */
					if (vlan_pdns[i].ip_pass_enable)
						nat_entry.isVlan = IsVlanIPv4(orig_dst_ip, &VlanID);
					if (nat_entry.isVlan)
						nat_entry.IsVlanUp = true;
					ip_pass_enable = vlan_pdns[i].ip_pass_enable;
					break;
				}
			}
			if (!status)
#endif
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Neither orig src ip:0x%x Nor orig Dst IP:0x%x equal to wan ip:0x%x\n",
					orig_src_ip, orig_dst_ip, wan_ipaddr);

#ifdef CT_OPT
				HandleLan2Lan(ct, type, &rule);
#endif
				return;
			}
		}
	 }

	 if(IPS_DST_NAT == status || IPS_SRC_NAT == status)
	 {
		 PopulateTCPorUDPEntry(ct, status, &rule);
#ifdef FEATURE_VLAN_MPDN
		 rule.public_ip = public_ip;
#else
		 rule.public_ip = wan_ipaddr;
#endif
	}
	else
	{
		IPACM_LOG(IPACM_LOG_DEBUG,"Neither source Nor destination nat\n");
		goto IGNORE;
	}

	 if ((rule.private_ip != wan_ipaddr)
#ifdef FEATURE_VLAN_MPDN
		&& (!embedded_vlan)
#endif
		 )
	 {
		 isAdd = AddIface(&rule, &nat_entry.isTempEntry, nat_entry.IsVlanUp,
		 	ip_pass_enable, ip_pass_dummy_ip, ip_pass_skip_nat);
		 if (!isAdd)
		 {
			 goto IGNORE;
		 }
	 }
	 else
	 {
		 if (isStaMode)
		 {
			 IPACM_LOG(IPACM_LOG_DEBUG, "In STA mode, ignore connections destinated to STA interface\n");
			 goto IGNORE;
		 }

		 /* Suppressing NAT entry for Q6 WAN connections when IP Pass not enabled. */
		 if ((!ip_pass_enable) && (IPACM_Iface::ipacmcfg->GetIPAVer() >= IPA_HW_v5_5))
			  goto IGNORE;

		 IPACM_LOG(IPACM_LOG_DEBUG, "For embedded connections add dummy nat rule\n");
		 IPACM_LOG(IPACM_LOG_DEBUG, "Change private port %d to %d\n",
				  rule.private_port, rule.public_port);
		 rule.private_port = rule.public_port;
		if (ip_pass_enable)
			rule.ip_pass_entry = true;
	 }

	 CheckSTAClient(&rule, &nat_entry.isTempEntry);
	 nat_entry.rule = &rule;
#ifdef FEATURE_VLAN_MPDN
	AddORDeleteNatEntry(&nat_entry, &SendVlanEvent);
	if(VlanID > 0 && SendVlanEvent)
	{
		ipacm_cmd_q_data evt_data;
		ipacm_event_route_vlan *data;

		evt_data.event = IPA_ROUTE_ADD_VLAN_PDN_EVENT;
		data = (ipacm_event_route_vlan *)malloc(sizeof(ipacm_event_route_vlan));
		if(!data)
		{
			IPACM_LOG(IPACM_LOG_ERR, "couldn't allocate memory for new vlan pdn event\n");
			return;
		}
		memset(data, 0, sizeof(ipacm_event_route_vlan));
		data->iptype = IPA_IP_v4;
		data->VlanID = VlanID;
		data->wan_ipv4_addr = public_ip;
		if(!isStaMode)
		{
			if (IPACM_Wan::is_xlat_by_ipv4(public_ip)){
				data->iptype = IPA_IP_MAX;
				data->wan_ipv6_prefix[0]=IPA_DUMMY_PREFIX;
			}
		}
		evt_data.evt_data = data;
		IPACM_LOG(IPACM_LOG_INFO, "sending IPA_ROUTE_ADD_VLAN_PDN_EVENT vlan id %d, iptype %d,\n",
				data->VlanID,
			 	data->iptype);
		iptodot("pdn ip", public_ip);

		IPACM_EvtDispatcher::PostEvt(&evt_data);
	}
#else
	 AddORDeleteNatEntry(&nat_entry, NULL);
#endif
	 return;

IGNORE:
	IPACM_LOG(IPACM_LOG_DEBUG, "ignoring below Nat Entry\n");
	iptodot("ProcessTCPorUDPMsg(): target ip or dst ip", rule.target_ip);
	IPACM_LOG(IPACM_LOG_DEBUG, "target port or dst port: 0x%x Decimal:%d\n", rule.target_port,
			rule.target_port);
	iptodot("ProcessTCPorUDPMsg(): private ip or src ip", rule.private_ip);
	IPACM_LOG(IPACM_LOG_DEBUG, "private port or src port: 0x%x, Decimal:%d\n", rule.private_port,
			rule.private_port);
	IPACM_LOG(IPACM_LOG_DEBUG, "public port or reply dst port: 0x%x, Decimal:%d\n",
			rule.public_port, rule.public_port);
	IPACM_LOG(IPACM_LOG_DEBUG, "Protocol: %d, destination nat flag: %d\n",
			rule.protocol, rule.dst_nat);
	return;
}

void IPACM_ConntrackListener::ProcessTCPorUDPMsg_v6(const ipacm_ct_evt_data* evt_data, NatEntryBase& entry)
{
	IPACM_LOG(IPACM_LOG_DEBUG, "Received conntrack event with type: %d\n", evt_data->type);
	entry.DebugDump("with");

	bool isTempEntry = false;
	entry.isVlan = false;
	entry.IsVlanUp = false;
	bool SendVlanEvent = false;
	uint16_t VlanID = 0;
	int vlan_idx = 0;
	int i = 0;

	struct nf_conntrack *ct = evt_data->ct;

	if (entry.m_direction != NatEntryBase::DirectionUnknown)
	{
		CheckSTAClient_v6(entry, isTempEntry);
	}

	if(!IPACM_Iface::ipacmcfg->ipv6_nat_enable)
	{
		uint64_t src_ipv6_msb = 0;

		if (entry.m_direction == NatEntryBase::DirectionUnknown)
		{
			if (!IsIpv6PrivateSubnet(entry.GetClientIp()) &&
				!IsIpv6PrivateSubnet(entry.GetTargetIp()))
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "Ignore the entry\n");
				return;
			}
			isTempEntry = true;
		}

		if (entry.m_direction == NatEntryBase::DirectionUnknown ||
			entry.m_direction == NatEntryBase::DirectionOutbound ||
			entry.m_direction == NatEntryBase::DirectionInbound)
		{
			src_ipv6_msb = ((Ipv6IpAddress &)entry.GetClientIp()).GetMsb();
		}

		entry.isVlan = IsVlanIPv6(((Ipv6IpAddress &)entry.GetClientIp()), &VlanID);

		if(entry.isVlan)
		{
			entry.IsVlanUp = false;
			for(i = 0; i < IPA_MAX_NUM_HW_PDNS; i++)
			{
				if(((src_ipv6_msb >> 32) == v6_vlan_pdns[i].ipv6_prefix[0]) &&
					((src_ipv6_msb & 0x00000000FFFFFFFF) ==
						v6_vlan_pdns[i].ipv6_prefix[1]))
				{
					for(vlan_idx = 0; vlan_idx < IPA_MAX_NUM_SW_PDNS; vlan_idx++)
					{
						if(VlanID == v6_vlan_pdns[i].associated_VIDs[vlan_idx])
						{
							IPACM_LOG(IPACM_LOG_DEBUG, "CT: vlan pdn already up for \n");
							IPACM_LOG(IPACM_LOG_DEBUG, "0x%08x-%08x-%08x-%08x\n",
								((((Ipv6IpAddress &)entry.GetClientIp()).GetMsb()) >> 32),
								((((Ipv6IpAddress &)entry.GetClientIp()).GetMsb()) & 0x00000000FFFFFFFF),
								((((Ipv6IpAddress &)entry.GetClientIp()).GetLsb()) >> 32),
								((((Ipv6IpAddress &)entry.GetClientIp()).GetLsb()) & 0x00000000FFFFFFFF));
							entry.IsVlanUp = true;
							break;
						}
					}
				}
			}
			if((i >= IPA_MAX_NUM_HW_PDNS) && (num_v6_vlan_pdns >= IPA_MAX_NUM_HW_PDNS) && (!entry.IsVlanUp))
			{
					IPACM_LOG(IPACM_LOG_DEBUG, "IP 0x%08x-%08x-%08x-%08x\n",
						((((Ipv6IpAddress &)entry.GetClientIp()).GetMsb()) >> 32),
						((((Ipv6IpAddress &)entry.GetClientIp()).GetMsb()) & 0x00000000FFFFFFFF),
						((((Ipv6IpAddress &)entry.GetClientIp()).GetLsb()) >> 32),
						((((Ipv6IpAddress &)entry.GetClientIp()).GetLsb()) & 0x00000000FFFFFFFF));
					IPACM_LOG(IPACM_LOG_ERR, "CT: can't add more PDN, already got max \n");
					return;
			}
			IPACM_LOG(IPACM_LOG_DEBUG, "IsVlanUp %d\n", entry.IsVlanUp);
		}

		IPACM_LOG(IPACM_LOG_DEBUG, "Entry temp:%d isvlan:%d isvlanup:%d\n", isTempEntry, entry.isVlan, entry.IsVlanUp);

#ifdef FEATURE_VLAN_MPDN
		AddORDeleteNatEntry_v6(evt_data, entry, isTempEntry, &SendVlanEvent);

		if(SendVlanEvent)
	 	{
			ipacm_cmd_q_data evt_data;
			ipacm_event_route_vlan *data;

			evt_data.event = IPA_ROUTE_ADD_VLAN_PDN_EVENT;

			data = (ipacm_event_route_vlan *)malloc(sizeof(ipacm_event_route_vlan));
			if(!data)
			{
				IPACM_LOG(IPACM_LOG_ERR, "couldn't allocate memory for new vlan pdn event\n");
				return;
			}

			memset(data, 0, sizeof(ipacm_event_route_vlan));

			data->iptype = IPA_IP_v6;
			data->VlanID = VlanID;
			data->wan_ipv6_prefix[0] =
				(uint32_t)((((Ipv6IpAddress &)entry.GetClientIp()).GetMsb() >> 32)
				& 0x00000000FFFFFFFF);
			data->wan_ipv6_prefix[1] =
				(uint32_t)((Ipv6IpAddress &)entry.GetClientIp()).GetMsb()
				& 0x00000000FFFFFFFF;
			IPACM_LOG(IPACM_LOG_DEBUG, "Sending IPv6 address: msb 0x%08x lsb 0x%08x\n",
					data->wan_ipv6_prefix[0],
					data->wan_ipv6_prefix[1]);
			evt_data.evt_data = data;
			IPACM_LOG(IPACM_LOG_DEBUG, "sending IPA_ROUTE_ADD_VLAN_PDN_EVENT vlan id %d, iptype %d,\n",
					data->VlanID,
					data->iptype);

			IPACM_EvtDispatcher::PostEvt(&evt_data);
		}
#endif
		IPACM_LOG(IPACM_LOG_DEBUG, "return\n");
		return;
	}
	else
	{
		uint32_t status = 0;

		status = nfct_get_attr_u32(ct, ATTR_STATUS);

		if(IPS_DST_NAT & status)
		{
			status = IPS_DST_NAT;

			entry.isVlan = IsVlanIPv6(((Ipv6IpAddress &)entry.GetClientIp()), &VlanID);
			if(entry.isVlan)
			{
				i = 0;
				entry.IsVlanUp = false;
				for(i = 0; i < IPA_MAX_NUM_HW_PDNS; i++)
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "vlan prefix address: 0x%08x-%08x i: %d compare IPv6 address: 0x%08x-%08x check %d %d vid_cnt %d\n",
						v6_vlan_pdns[i].ipv6_prefix[0], v6_vlan_pdns[i].ipv6_prefix[1],i,
						((((Ipv6IpAddress &)entry.GetPublicIp()).GetMsb()) >> 32),
						((((Ipv6IpAddress &)entry.GetPublicIp()).GetMsb()) & 0x00000000FFFFFFFF),
						v6_vlan_pdns[i].ipv6_prefix[0] == ((((Ipv6IpAddress &)entry.GetPublicIp()).GetMsb()) >> 32),
						v6_vlan_pdns[i].ipv6_prefix[1] == ((((Ipv6IpAddress &)entry.GetPublicIp()).GetMsb()) & 0x00000000FFFFFFFF),
						v6_vlan_pdns[i].VID_cnt);

					/* check if we already got vlan_pdn_up event for this ip */
					if(v6_vlan_pdns[i].ipv6_prefix[0] ==
						((((Ipv6IpAddress &)entry.GetPublicIp()).GetMsb()) >> 32) &&
						v6_vlan_pdns[i].ipv6_prefix[1] ==
						((((Ipv6IpAddress &)entry.GetPublicIp()).GetMsb()) & 0x00000000FFFFFFFF))
					{
						for(vlan_idx = 0; vlan_idx < IPA_MAX_NUM_SW_PDNS; vlan_idx++)
						{
							if(VlanID == v6_vlan_pdns[i].associated_VIDs[vlan_idx])
							{
								IPACM_LOG(IPACM_LOG_DEBUG, "DST_NAT: vlan pdn already up for \n");
								IPACM_LOG(IPACM_LOG_DEBUG, "IP 0x%08x-%08x-%08x-%08x\n",
									((((Ipv6IpAddress &)entry.GetClientIp()).GetMsb()) >> 32),
									((((Ipv6IpAddress &)entry.GetClientIp()).GetMsb()) & 0x00000000FFFFFFFF),
									((((Ipv6IpAddress &)entry.GetClientIp()).GetLsb()) >> 32),
									((((Ipv6IpAddress &)entry.GetClientIp()).GetLsb()) & 0x00000000FFFFFFFF));
								entry.IsVlanUp = true;
								break;
							}
						}
				 	}
			 	}

				if((i >= IPA_MAX_NUM_HW_PDNS) && (num_v6_vlan_pdns >= IPA_MAX_NUM_HW_PDNS) && (!entry.IsVlanUp))
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "IP 0x%08x-%08x-%08x-%08x\n",
						((((Ipv6IpAddress &)entry.GetClientIp()).GetMsb()) >> 32),
						((((Ipv6IpAddress &)entry.GetClientIp()).GetMsb()) & 0x00000000FFFFFFFF),
						((((Ipv6IpAddress &)entry.GetClientIp()).GetLsb()) >> 32),
						((((Ipv6IpAddress &)entry.GetClientIp()).GetLsb()) & 0x00000000FFFFFFFF));
					IPACM_LOG(IPACM_LOG_ERR, "dst NAT: can't add more PDN, already got max \n");
					return;
				}
				IPACM_LOG(IPACM_LOG_DEBUG, "IsVlanUp %d\n", entry.IsVlanUp);
			}
		}
		else if(IPS_SRC_NAT & status)
		{
			i = 0;
			status = IPS_SRC_NAT;
			entry.isVlan = IsVlanIPv6(((Ipv6IpAddress &)entry.GetClientIp()), &VlanID);
			if(entry.isVlan)
			{
				IPACM_LOG(IPACM_LOG_DEBUG, "vlan prefix address: 0x%08x-%08x i: %d compare IPv6 address: 0x%08x-%08x check %d %d vid_cnt %d\n",
						v6_vlan_pdns[i].ipv6_prefix[0], v6_vlan_pdns[i].ipv6_prefix[1],i,
						((((Ipv6IpAddress &)entry.GetPublicIp()).GetMsb()) >> 32),
						((((Ipv6IpAddress &)entry.GetPublicIp()).GetMsb()) & 0x00000000FFFFFFFF),
						v6_vlan_pdns[i].ipv6_prefix[0] == ((((Ipv6IpAddress &)entry.GetPublicIp()).GetMsb()) >> 32),
						v6_vlan_pdns[i].ipv6_prefix[1] == ((((Ipv6IpAddress &)entry.GetPublicIp()).GetMsb()) & 0x00000000FFFFFFFF),
						v6_vlan_pdns[i].VID_cnt);

				entry.IsVlanUp = false;
				for(i = 0; i < IPA_MAX_NUM_HW_PDNS; i++)
				{
					/* check if we already got vlan_pdn_up event for this ip */
					if(v6_vlan_pdns[i].ipv6_prefix[0] ==
						((((Ipv6IpAddress &)entry.GetPublicIp()).GetMsb()) >> 32) &&
						v6_vlan_pdns[i].ipv6_prefix[1] ==
						((((Ipv6IpAddress &)entry.GetPublicIp()).GetMsb()) & 0x00000000FFFFFFFF))
					{
						for(vlan_idx = 0; vlan_idx < IPA_MAX_NUM_SW_PDNS; vlan_idx++)
						{
							if(VlanID == v6_vlan_pdns[i].associated_VIDs[vlan_idx])
							{
								IPACM_LOG(IPACM_LOG_DEBUG, "SRC_NAT: vlan pdn already up for \n");
								IPACM_LOG(IPACM_LOG_DEBUG, "IP 0x%08x-%08x-%08x-%08x\n",
									((((Ipv6IpAddress &)entry.GetClientIp()).GetMsb()) >> 32),
									((((Ipv6IpAddress &)entry.GetClientIp()).GetMsb()) & 0x00000000FFFFFFFF),
									((((Ipv6IpAddress &)entry.GetClientIp()).GetLsb()) >> 32),
									((((Ipv6IpAddress &)entry.GetClientIp()).GetLsb()) & 0x00000000FFFFFFFF));
								entry.IsVlanUp = true;
								break;
							}
						}
					}
				}

				if((i >= IPA_MAX_NUM_HW_PDNS) && (num_v6_vlan_pdns >= IPA_MAX_NUM_HW_PDNS) && (!entry.IsVlanUp))
				{
					IPACM_LOG(IPACM_LOG_DEBUG, "IP 0x%08x-%08x-%08x-%08x\n",
						((((Ipv6IpAddress &)entry.GetClientIp()).GetMsb()) >> 32),
						((((Ipv6IpAddress &)entry.GetClientIp()).GetMsb()) & 0x00000000FFFFFFFF),
						((((Ipv6IpAddress &)entry.GetClientIp()).GetLsb()) >> 32),
						((((Ipv6IpAddress &)entry.GetClientIp()).GetLsb()) & 0x00000000FFFFFFFF));
					IPACM_LOG(IPACM_LOG_ERR, "src NAT: can't add more PDN, already got max \n");
					return;
				}
				IPACM_LOG(IPACM_LOG_DEBUG, "IsVlanUp %d\n", entry.IsVlanUp);
			 }
		}
		else
	 	{
			IPACM_LOG(IPACM_LOG_DEBUG, "Neither Destination nor Source nat flag Set\n");
			goto IGNORE;
		}

		AddORDeleteNatEntry_v6(evt_data, entry, isTempEntry, &SendVlanEvent);

		if(SendVlanEvent)
	 	{
			ipacm_cmd_q_data evt_data;
			ipacm_event_route_vlan *data;

			evt_data.event = IPA_ROUTE_ADD_VLAN_PDN_EVENT;
			data = (ipacm_event_route_vlan *)malloc(sizeof(ipacm_event_route_vlan));
			if(!data)
			{
				IPACM_LOG(IPACM_LOG_ERR, "couldn't allocate memory for new vlan pdn event\n");
				return;
			}
			memset(data, 0, sizeof(ipacm_event_route_vlan));
			data->iptype = IPA_IP_v6;
			data->VlanID = VlanID;
			data->wan_ipv6_prefix[0] =
				(uint32_t)((((Ipv6IpAddress &)entry.GetPublicIp()).GetMsb() >> 32)
				& 0x00000000FFFFFFFF);
			data->wan_ipv6_prefix[1] =
				(uint32_t)((Ipv6IpAddress &)entry.GetPublicIp()).GetMsb()
				& 0x00000000FFFFFFFF;
			IPACM_LOG(IPACM_LOG_DEBUG, "Sending IPv6 address: msb 0x%08x lsb 0x%08x\n",
					data->wan_ipv6_prefix[0],
					data->wan_ipv6_prefix[1]);

			evt_data.evt_data = data;
			IPACM_LOG(IPACM_LOG_DEBUG, "sending IPA_ROUTE_ADD_VLAN_PDN_EVENT vlan id %d, iptype %d,\n",
					data->VlanID,
					data->iptype);

			IPACM_EvtDispatcher::PostEvt(&evt_data);
		}

		IPACM_LOG(IPACM_LOG_DEBUG, "return\n");
		return;

IGNORE:
	IPACM_LOG(IPACM_LOG_DEBUG, "ignoring below v6 CT or Nat Entry\n");
	IPACM_LOG(IPACM_LOG_DEBUG, "Client IP 0x%08x-%08x-%08x-%08x\n",
		((((Ipv6IpAddress &)entry.GetClientIp()).GetMsb()) >> 32),
		((((Ipv6IpAddress &)entry.GetClientIp()).GetMsb()) & 0x00000000FFFFFFFF),
		((((Ipv6IpAddress &)entry.GetClientIp()).GetLsb()) >> 32),
		((((Ipv6IpAddress &)entry.GetClientIp()).GetLsb()) & 0x00000000FFFFFFFF));
	return;
	}

}

void IPACM_ConntrackListener::HandleSTAClientAddEvt(uint32_t clnt_ip_addr)
{
	 int cnt;
	 IPACM_LOG(IPACM_LOG_DEBUG, "Received STA client 0x%x\n", clnt_ip_addr);

	 if(StaClntCnt >= MAX_STA_CLNT_IFACES)
	 {
		IPACM_LOG(IPACM_LOG_DEBUG,"Max STA client reached, ignore 0x%x\n", clnt_ip_addr);
		return;
	 }

	 for(cnt=0; cnt<MAX_STA_CLNT_IFACES; cnt++)
	 {
		if(sta_clnt_ipv4_addr[cnt] != 0 &&
		 sta_clnt_ipv4_addr[cnt] == clnt_ip_addr)
		{
			IPACM_LOG(IPACM_LOG_DEBUG,"Ignoring duplicate one 0x%x\n", clnt_ip_addr);
			break;
		}

		if(sta_clnt_ipv4_addr[cnt] == 0)
		{
			IPACM_LOG(IPACM_LOG_DEBUG,"Adding STA client 0x%x at Index: %d\n",
					clnt_ip_addr, cnt);
			sta_clnt_ipv4_addr[cnt] = clnt_ip_addr;
			StaClntCnt++;
			IPACM_LOG(IPACM_LOG_DEBUG,"STA client cnt %d\n", StaClntCnt);
			break;
		}

	 }

	 nat_inst->FlushTempEntries(clnt_ip_addr, true);
	 return;
}

void IPACM_ConntrackListener::HandleSTAClientAddEvt_v6(const IpAddress& ip)
{

	if (!IsIpv6CTEnabled() || !ip.Valid())
	{
		IPACM_LOG(IPACM_LOG_DEBUG,"Ignoring\n");
		return;
	}

	ip.DebugDump("Add STA client with following address\n");

	if (StaClntCnt_v6 >= MAX_STA_CLNT_IFACES)
	{
		IPACM_LOG(IPACM_LOG_DEBUG,"Max STA client reached, ignore\n");
		return;
	}

	if (sta_clnt_ipv6_addr.Find(ip) != NULL)
	{
		IPACM_LOG(IPACM_LOG_DEBUG,"Ignoring duplicate\n");
	}
	else
	{
		++StaClntCnt_v6;
		IpAddress* entry = sta_clnt_ipv6_addr.GetFirstEmpty();
		if (entry)
		{
			*entry = ip;
			IPACM_LOG(IPACM_LOG_DEBUG,"STA client cnt %d\n", StaClntCnt_v6);
		}
		else
			IPACM_LOG(IPACM_LOG_DEBUG, "Entry is NULL\n");
	}

	ipv6ct_inst->FlushTempEntries(ip, true, false, true);

	IPACM_LOG(IPACM_LOG_DEBUG, "Successfully added STA client\n");
}

void IPACM_ConntrackListener::HandleSTAClientDelEvt(uint32_t clnt_ip_addr)
{
	 int cnt;
	 IPACM_LOG(IPACM_LOG_DEBUG, "Received STA client 0x%x\n", clnt_ip_addr);

	 for(cnt=0; cnt<MAX_STA_CLNT_IFACES; cnt++)
	 {
		if(sta_clnt_ipv4_addr[cnt] != 0 &&
		 sta_clnt_ipv4_addr[cnt] == clnt_ip_addr)
		{
			IPACM_LOG(IPACM_LOG_DEBUG,"Deleting STA client 0x%x at index: %d\n",
					clnt_ip_addr, cnt);
			sta_clnt_ipv4_addr[cnt] = 0;
			nat_inst->DelEntriesOnSTAClntDiscon(clnt_ip_addr);
			StaClntCnt--;
			IPACM_LOG(IPACM_LOG_DEBUG,"STA client cnt %d\n", StaClntCnt);
			break;
		}
	 }

	 nat_inst->FlushTempEntries(clnt_ip_addr, false);
   return;
}

void IPACM_ConntrackListener::HandleSTAClientDelEvt_v6(const IpAddress& ip)
{
	if (!IsIpv6CTEnabled() || !ip.Valid())
	{
		IPACM_LOG(IPACM_LOG_DEBUG,"Ignoring\n");
		return;
	}

	ip.DebugDump("Delete STA client with following address\n");

	IpAddress* entry = sta_clnt_ipv6_addr.Find(ip);
	if (entry == NULL)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "The received IP is not an STA client\n");
	}
	else
	{
		--StaClntCnt_v6;
		entry->Clear();
		ipv6ct_inst->DelEntriesOnSTAClntDiscon(ip);
		IPACM_LOG(IPACM_LOG_DEBUG,"STA client cnt %d\n", StaClntCnt_v6);
	}

	ipv6ct_inst->FlushTempEntries(ip, false, false, true);

	IPACM_LOG(IPACM_LOG_DEBUG, "Successfully deleted STA client\n");
}
#ifdef FEATURE_IPV6_NAT
void IPACM_ConntrackListener::CreateIpv6NatEntryFromCtEventData(const ipacm_ct_evt_data* evt_data,
	Ipv6NatEntry& entry) const
{
	struct nfct_attr_grp_ipv6 orig_params;
	struct nfct_attr_grp_ipv6 repl_params;
	uint16_t srcPort, dstPort;
	uint16_t replSrcPort, replDstPort;

	nfct_get_attr_grp(evt_data->ct, ATTR_GRP_ORIG_IPV6, (void *)&orig_params);
	nfct_get_attr_grp(evt_data->ct, ATTR_GRP_REPL_IPV6, (void *)&repl_params);
	Ipv6IpAddress srcAddr(orig_params.src, true), dstAddr(orig_params.dst, true);
	Ipv6IpAddress replSrcAddr(repl_params.src, true), replDstAddr(repl_params.dst, true);

	srcPort = nfct_get_attr_u16(evt_data->ct, ATTR_ORIG_PORT_SRC);
	dstPort = nfct_get_attr_u16(evt_data->ct, ATTR_ORIG_PORT_DST);
	replSrcPort = nfct_get_attr_u16(evt_data->ct, ATTR_REPL_PORT_SRC);

	if(!replSrcPort)
	{
		IPACM_LOG(IPACM_LOG_DEBUG,"Received 0 replSrcPort\n");
		goto bail;
	}
	replDstPort = nfct_get_attr_u16(evt_data->ct, ATTR_REPL_PORT_DST);
	if(!replDstPort)
	{
		IPACM_LOG(IPACM_LOG_DEBUG,"Received 0 replDstPort\n");
		goto bail;
	}

	entry.m_protocol = nfct_get_attr_u8(evt_data->ct, ATTR_ORIG_L4PROTO);
	if(entry.m_protocol == IPPROTO_UDP)
	{
		IPACM_LOG(IPACM_LOG_DEBUG,"Received UDP packet\n");
	}
	else if(entry.m_protocol == IPPROTO_TCP)
	{
		IPACM_LOG(IPACM_LOG_DEBUG,"Received TCP packet\n");
	}
	else
	{
		IPACM_LOG(IPACM_LOG_DEBUG,"Received unexpected protocol %d conntrack message\n", entry.m_protocol);
		goto bail;
	}

	if(!replDstAddr.IsGlobalAddr() && !dstAddr.IsGlobalAddr())
	{
		IPACM_LOG(IPACM_LOG_DEBUG,"addresses aren't global, bail\n");
		goto bail;
	}

	/* E2E case */
	if(nat_iface_ipv6_addr.Find(srcAddr) != NULL)
	{
		IPACM_LOG(IPACM_LOG_DEBUG,"found src addr in nat iface list - OUTBOUND\n");
		entry.m_direction = NatEntryBase::DirectionOutbound;
	}
	else if(nat_iface_ipv6_addr.Find(replSrcAddr) != NULL)
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "found replSrcAddr addr in nat iface list - INBOUND\n");
	}
	/*
	 * embedded case
	 * for mpdn case we need to revisit this and go over all offloaded PDNs
	 */
	else if((srcAddr == wan_ipaddr_v6) || (replSrcAddr == wan_ipaddr_v6))
	{
		if(isStaMode)
		{
			IPACM_LOG(IPACM_LOG_DEBUG,"Don't install dummy rules in STA mode\n");
			goto bail;
		}
		IPACM_LOG(IPACM_LOG_DEBUG," Embedded - setting to dummy\n");
		entry.m_isDummy = true;
		/*
		* for IPv6CT direction shall be installed as allow all
		*/
		if (srcAddr == wan_ipaddr_v6)
			entry.m_direction = NatEntryBase::DirectionOutbound;
		else
			entry.m_direction = NatEntryBase::DirectionInbound;
	}
	/* nonnat iface case, need to create dummy nat rule with public ip  */
	else if((nonnat_iface_ipv6_addr.Find(srcAddr) != NULL) ||
		(nonnat_iface_ipv6_addr.Find(replSrcAddr) != NULL))
	{
		if(isStaMode)
		{
			IPACM_LOG(IPACM_LOG_DEBUG,"Don't install dummy rules in STA mode\n");
			goto bail;
		}

		IPACM_LOG(IPACM_LOG_DEBUG, "nonnat - setting to dummy src_port:%d dst_port:%d\n",
			ntohs(srcPort), ntohs(dstPort));
		entry.m_isDummy = true;

		/*
		* for IPv6CT direction shall be installed as allow all
		* override private ip with public ip
		*/
		if(nonnat_iface_ipv6_addr.Find(srcAddr))
		{
			IPACM_LOG(IPACM_LOG_DEBUG,"outbound nonnat - override private with public ip\n");
			entry.m_direction = NatEntryBase::DirectionOutbound;
			srcAddr = replDstAddr;
			srcPort = replDstPort;
		}
		else
		{
			IPACM_LOG(IPACM_LOG_DEBUG,"inbound nonnat - override private with public ip\n");
			entry.m_direction = NatEntryBase::DirectionInbound;
			replSrcAddr = dstAddr;
			replSrcPort = dstPort;
		}
	}
	/* we probably didn't get the neigh event and this is going to Temp */
	else
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "Neither source Nor destination NAT. entry invalid src_port:%d "
			"dst_port:%d\n", ntohs(srcPort), ntohs(dstPort));
		goto bail;
	}

	/* need to fill the fields as if it is an outbound connection */
	if(entry.m_direction == NatEntryBase::DirectionOutbound)
	{
		srcAddr.DebugDump("srcAddr (private ip):");
		replDstAddr.DebugDump("replDstAddr (public ip):");
		dstAddr.DebugDump("dstAddr (target ip):");
		replSrcAddr.DebugDump("replSrcAddr (target ip):");

		entry.m_srcAddr = srcAddr;
		entry.m_public_address = replDstAddr;
		entry.m_srcPort = ntohs(srcPort);
		entry.m_publicPort = ntohs(replDstPort);
		entry.m_dstAddr = dstAddr;
		entry.m_dstPort = ntohs(dstPort);
	}
	else if(entry.m_direction == NatEntryBase::DirectionInbound)
	{
		srcAddr.DebugDump("srcAddr (target ip):");
		replDstAddr.DebugDump("replDstAddr (target ip):");
		dstAddr.DebugDump("dstAddr (public ip):");
		replSrcAddr.DebugDump("replSrcAddr (private ip):");

		entry.m_srcAddr = replSrcAddr;
		entry.m_public_address = dstAddr;
		entry.m_srcPort = ntohs(replSrcPort);
		entry.m_publicPort = ntohs(dstPort);
		entry.m_dstAddr = srcAddr;
		entry.m_dstPort = ntohs(srcPort);
	}
	else
	{
		IPACM_LOG(IPACM_LOG_ERR, "Bad direction %d\n", entry.m_direction);
		goto bail;
	}

	if(ipv6ct_inst->isAlgPort(entry.m_protocol, entry.m_srcPort) ||
		ipv6ct_inst->isAlgPort(entry.m_protocol, entry.m_dstPort))
	{
		IPACM_LOG(IPACM_LOG_ERR, "Don't install dummy rules for ALG Traffic src_port:%d, dst_port:%d\n",
			entry.m_srcPort, entry.m_dstPort);
		goto bail;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "return\n");
	return;

bail:
	IPACM_LOG(IPACM_LOG_DEBUG, "Bailed v6 NAT Entry src_port:%d dst_port:%d\n",
		ntohs(srcPort), ntohs(dstPort));
	srcAddr.DebugDump("srcAddr");
	replDstAddr.DebugDump("replDstAddr");
	dstAddr.DebugDump("dstAddr");
	replSrcAddr.DebugDump("replSrcAddr");
	entry.Clear();
}
#endif

void IPACM_ConntrackListener::CreateIpv6ctEntryFromCtEventData(const ipacm_ct_evt_data* evt_data,
	Ipv6ctEntry& entry) const
{
	struct nfct_attr_grp_ipv6 orig_params;
	nfct_get_attr_grp(evt_data->ct, ATTR_GRP_ORIG_IPV6, (void *)&orig_params);
	const Ipv6IpAddress srcAddr(orig_params.src, true), dstAddr(orig_params.dst, true);

	uint16_t srcPort = nfct_get_attr_u16(evt_data->ct, ATTR_ORIG_PORT_SRC);
	uint16_t dstPort = nfct_get_attr_u16(evt_data->ct, ATTR_ORIG_PORT_DST);

	entry.m_protocol = nfct_get_attr_u8(evt_data->ct, ATTR_ORIG_L4PROTO);
	if (entry.m_protocol == IPPROTO_UDP)
	{
		IPACM_LOG(IPACM_LOG_DEBUG,"Received UDP packet\n");
	}
	else if (entry.m_protocol == IPPROTO_TCP)
	{
		IPACM_LOG(IPACM_LOG_DEBUG,"Received TCP packet\n");
	}
	else
	{
		IPACM_LOG(IPACM_LOG_DEBUG,"Received unexpected protocl %d conntrack message\n", entry.m_protocol);
		goto bail;
	}

	if(!srcAddr.IsGlobalAddr() || !dstAddr.IsGlobalAddr())
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "addresses aren't global, bail\n");
		goto bail;
	}

	if (nat_iface_ipv6_addr.Find(srcAddr) != NULL)
	{
		entry.m_direction = NatEntryBase::DirectionOutbound;
	}
	else if (nat_iface_ipv6_addr.Find(dstAddr) != NULL)
	{
		entry.m_direction = NatEntryBase::DirectionInbound;
	}
	else if (srcAddr == wan_ipaddr_v6 || nonnat_iface_ipv6_addr.Find(srcAddr) != NULL)
	{
		if (isStaMode)
		{
			IPACM_LOG(IPACM_LOG_DEBUG,"Don't install dummy rules in STA mode\n");
			goto bail;
		}

		IPACM_LOG(IPACM_LOG_DEBUG, "setting to dummy %d %d\n", srcPort, dstPort);
		entry.m_isDummy = true;
		entry.m_direction = NatEntryBase::DirectionOutbound;
	}
	else if (dstAddr == wan_ipaddr_v6 || nonnat_iface_ipv6_addr.Find(dstAddr) != NULL)
	{
		if (isStaMode)
		{
			IPACM_LOG(IPACM_LOG_DEBUG,"Don't install dummy rules in STA mode\n");
			goto bail;
		}

		IPACM_LOG(IPACM_LOG_DEBUG,"setting to dummy\n");
		entry.m_isDummy = true;
		entry.m_direction = NatEntryBase::DirectionInbound;
	}
	else
	{
		IPACM_LOG(IPACM_LOG_DEBUG,"Neither source Nor destination NAT. Should be decided during adding the client\n");
		entry.m_direction = NatEntryBase::DirectionUnknown;
	}

	if (entry.m_direction == NatEntryBase::DirectionOutbound || entry.m_direction == NatEntryBase::DirectionUnknown)
	{
		entry.m_srcAddr = srcAddr;
		entry.m_srcPort = ntohs(srcPort);
		entry.m_dstAddr = dstAddr;
		entry.m_dstPort = ntohs(dstPort);
	}
	else if (entry.m_direction == NatEntryBase::DirectionInbound)
	{
		entry.m_srcAddr = dstAddr;
		entry.m_srcPort = ntohs(dstPort);
		entry.m_dstAddr = srcAddr;
		entry.m_dstPort = ntohs(srcPort);
	}
	else
	{
		IPACM_LOG(IPACM_LOG_ERR, "Bad direction %d\n", entry.m_direction);
		goto bail;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "return\n");
	return;

bail:
	IPACM_LOG(IPACM_LOG_DEBUG, "Bailed v6 CT Entry src_port:%d dst_port:%d\n",
		ntohs(srcPort), ntohs(dstPort));
	entry.Clear();
}

bool IPACM_ConntrackListener::IsIpv6PrivateSubnet(const IpAddress& ip)
{
	bool ret = false;

#ifdef FEATURE_VLAN_MPDN
	if (pConfig == NULL)
	{
		pConfig = IPACM_Config::GetInstance();
	}

	if (pConfig != NULL)
	{
		const Ipv6IpAddress& ipv6 = static_cast<const Ipv6IpAddress&>(ip);
		for (int i = 0; i < pConfig->num_ipv6_prefixes; ++i)
		{
			if (ipv6.IsSameSubnet(pConfig->ipa_ipv6_prefixes[i].addr))
			{
				ret = true;
				break;
			}
		}
	}
	else
#endif
	{
		ret = ip.IsSameSubnet(wan_ipaddr_v6);
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "return\n");
	return ret;
}

void IPACM_ConntrackListener::start_query_conntrack_thread(ipa_ip_type iptype, void *ip_addr)
{
	struct query_nl_conntrack *query_nl_ct = (struct query_nl_conntrack *)calloc(1, sizeof(struct query_nl_conntrack));
	if (!query_nl_ct)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to allocate memory for query_nl_ct\n");
		return;
	}

	if (iptype == IPA_IP_v4)
	{
		query_nl_ct->is_ipv4 = true;
		query_nl_ct->ipv4_addr = *(uint32_t *)ip_addr;
		query_nl_ct->is_ipv6 = false;
	}
	else if (iptype == IPA_IP_v6)
	{
		query_nl_ct->is_ipv4 = false;
		query_nl_ct->ipv4_addr = 0;
		query_nl_ct->is_ipv6 = true;
		memcpy(query_nl_ct->ipv6_addr, ip_addr, sizeof(query_nl_ct->ipv6_addr));
	}
	else
	{
		IPACM_LOG(IPACM_LOG_ERR, "Invalid IP type\n");
		free(query_nl_ct);
		return;
	}

	pthread_t query_ct_thread;
	int ret = pthread_create(&query_ct_thread, NULL, query_conntracks, (void *)query_nl_ct);
	if (ret != 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to create query thread: %d\n", ret);
		free(query_nl_ct);
		return;
	}
	pthread_detach(query_ct_thread);
	IPACM_LOG(IPACM_LOG_DEBUG, "thread detached\n");
}
