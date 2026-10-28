/*
@file    IPACM_Bridge.cpp
@brief   This file implements bridge related functionalities

DESCRIPTION
Implementation of handling various events on bridge interfaces

Changes from Qualcomm Technologies, Inc. are provided under the following license:
Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
SPDX-License-Identifier: BSD-3-Clause-Clear
*/

#include <string.h>
#include <IPACM_Bridge.h>
#include "IPACM_Netlink.h"
#include "IPACM_Wan.h"

std::unordered_map<int, bridge_info_t> IPACM_Bridge::bridges;
std::unordered_map<int, pending_addr_t> IPACM_Bridge::pending_addrs;

void IPACM_Bridge::register_bridge(const char *iface_name, int if_index)
{
	auto it = bridges.find(if_index);
	if (it != bridges.end())
	{
		it->second.name = iface_name;
	}
	else
	{
		bridges[if_index] = { iface_name, 0 };
		IPACM_LOG(IPACM_LOG_DEBUG, "Registered bridge %s if_index: %d\n", iface_name, if_index);
	}

	auto pit = pending_addrs.find(if_index);
	if (pit != pending_addrs.end())
	{
		pending_addr_t saved = pit->second;
		pending_addrs.erase(pit);
		IPACM_LOG(IPACM_LOG_DEBUG, "Replaying pending addr 0x%x for bridge %s\n",
		          saved.ipv4_addr, iface_name);
		handle_addr_add(iface_name, if_index, saved.ipv4_addr, saved.ipv4_addr_mask);
	}
}

void IPACM_Bridge::deregister_bridge(int if_index)
{
	pending_addrs.erase(if_index);
	if (bridges.erase(if_index) > 0)
		IPACM_LOG(IPACM_LOG_DEBUG, "Deregistered bridge if_index: %d\n", if_index);
}

bool IPACM_Bridge::is_bridge_iface(const char *iface_name, int if_index)
{
	(void)iface_name;
	return bridges.find(if_index) != bridges.end();
}

void IPACM_Bridge::handle_addr_add(const char *iface_name, int if_index,
                                   uint32_t ipv4_addr, uint32_t ipv4_addr_mask)
{
	int skip_nat_set = 0;

	auto it = bridges.find(if_index);
	if (it == bridges.end())
	{
		/* This is to handle netlink events for bridge in order:
		 RTM_NEWLINK (ifi_change -1), RTM_NEWLINK (if_change: 256/0)
		 RTM_NEWADDR*/
		if (strstr(iface_name, "bridge") != NULL)
		{
			pending_addrs[if_index] = { ipv4_addr, ipv4_addr_mask };
			IPACM_LOG(IPACM_LOG_DEBUG, "Stashing addr 0x%x for pending bridge %s if_index: %d\n",
			          ipv4_addr, iface_name, if_index);
		}
		return;
	}

	IPACM_LOG(IPACM_LOG_DEBUG, "Handling addr_add for %s ipv4: 0x%x\n", iface_name, ipv4_addr);

	uint32_t new_subnet = (ipv4_addr & ipv4_addr_mask);

	if (it->second.ipv4_addr != 0)
	{
		if (it->second.ipv4_addr == new_subnet)
		{
			IPACM_LOG(IPACM_LOG_DEBUG, "bridge %s already has addr 0x%x\n", iface_name, it->second.ipv4_addr);
			return;
		}

		IPACM_LOG(IPACM_LOG_DEBUG, "bridge %s addr renew: 0x%x -> 0x%x\n",
		          iface_name, it->second.ipv4_addr, new_subnet);

		if (IPACM_Iface::ipacmcfg->DelPrivateSubnet(it->second.ipv4_addr, if_index) != true)
		{
			IPACM_LOG(IPACM_LOG_ERR, "Can't Delete old private subnet for %s addr: 0x%x\n",
			          iface_name, it->second.ipv4_addr);
			return;
		}
		it->second.ipv4_addr = 0;
	}

	/*This is to avoid installing IPA private subnet Filter rules in case of
	IPPT without NAT scenario to avoid packets taking SW path because we
	are installing private subnet rules with public IP assigned to bridge
	since bridge has no longer the private IP assigned. */

	for (int i = 0; i < MAX_NUM_IP_PASS_MPDN; i++)
	{
		if (IPACM_Iface::ipacmcfg->ip_pass_mpdn_table[i].valid_entry == true &&
		    IPACM_Iface::ipacmcfg->ip_pass_mpdn_table[i].ip_pass_skip_nat == 1)
		{
			skip_nat_set = 1;
			break;
		}
	}

	if (!skip_nat_set)
	{
		if (IPACM_Iface::ipacmcfg->AddPrivateSubnet(new_subnet, ipv4_addr_mask,
		    if_index, IPACM_Wan::wan_v4_collision_exists(ipv4_addr, ipv4_addr_mask)) == true)
		{
			it->second.ipv4_addr = new_subnet;
			IPACM_LOG(IPACM_LOG_DEBUG, "bridge %s subnet: 0x%x\n", iface_name, it->second.ipv4_addr);
		}
		else
		{
			IPACM_LOG(IPACM_LOG_ERR, "Can't Add private subnet for %s addr: 0x%x\n", iface_name, ipv4_addr);
		}
	}
}

void IPACM_Bridge::handle_addr_del(const char *iface_name, int if_index,
                                   uint32_t ipv4_addr)
{
	pending_addrs.erase(if_index);

	if (!is_bridge_iface(iface_name, if_index))
		return;

	IPACM_LOG(IPACM_LOG_DEBUG, "Handling addr_del for %s\n", iface_name);

	auto it = bridges.find(if_index);
	if (it == bridges.end() || it->second.ipv4_addr == 0)
	{
		IPACM_LOG(IPACM_LOG_DEBUG,
		          "No private subnet was added for %s, skipping DelPrivateSubnet\n",
		          iface_name);
		return;
	}

	if (IPACM_Iface::ipacmcfg->DelPrivateSubnet(it->second.ipv4_addr, if_index) == true)
	{
		it->second.ipv4_addr = 0;
		IPACM_LOG(IPACM_LOG_DEBUG, "Cleared subnet for bridge %s\n", iface_name);
	}
	else
	{
		IPACM_LOG(IPACM_LOG_ERR, "Can't Delete private subnet for %s addr: 0x%x\n", iface_name, it->second.ipv4_addr);
	}
}

void IPACM_Bridge::handle_link_down(const char *iface_name, int if_index)
{
	if (!is_bridge_iface(iface_name, if_index))
		return;

	IPACM_LOG(IPACM_LOG_DEBUG, "Handling link_down for %s if_index: %d\n", iface_name, if_index);

	auto it = bridges.find(if_index);
	bool subnet_was_added = (it != bridges.end() && it->second.ipv4_addr != 0);

	deregister_bridge(if_index);

	if (!subnet_was_added)
	{
		IPACM_LOG(IPACM_LOG_DEBUG,
		          "No private subnet was added for %s, skipping DelPrivateSubnetByIfIndex\n",
		          iface_name);
		return;
	}

	if (IPACM_Iface::ipacmcfg->DelPrivateSubnetByIfIndex(if_index) == false)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to delete private subnet for %s\n", iface_name);
	}
}

void IPACM_Bridge::wlan_pending_bridge(int if_index, int master_ifi_index, char *iface_name)
{
	int ret = 0;
	char master_dev_name[IF_NAME_LEN] = {0};
	uint32_t br_v4_addr = 0, br_v4_mask = 0;
	ipa_bridge_vlan_mapping_info mapping_info = {};
	IPACM_Config *config = IPACM_Iface::ipacmcfg;

	ret = ipa_get_if_name(master_dev_name, master_ifi_index);
	if (ret != IPACM_SUCCESS)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Failed to get name for bridge idx: %d\n", master_ifi_index);
		return;
	}
	IPACM_LOG(IPACM_LOG_DEBUG, "Received bridge idx: %d, name: %s\n",
	          master_ifi_index, master_dev_name);

	if (strncmp(master_dev_name, BRIDGE_0, IF_NAME_LEN) == 0)
	{
		IPACM_LOG(IPACM_LOG_ERR, "Not handling for default bridge\n");
		return;
	}

	mapping_info.vlan_id = DUMMY_VLAN_ID_BASE + if_index;
	if (config->get_bridge_vlan_mapping(&mapping_info, true))
	{
		memset(&mapping_info, 0, sizeof(mapping_info));
		mapping_info.vlan_id = DUMMY_VLAN_ID_BASE + if_index;
		strlcpy(mapping_info.bridge_name, master_dev_name, IF_NAME_LEN);
		IPACM_Iface::iface_addr_query(master_ifi_index, false, &br_v4_addr, &br_v4_mask);
		IPACM_LOG(IPACM_LOG_DEBUG, "Received bridge V4: 0x%x mask: 0x%x\n", br_v4_addr, br_v4_mask);
		mapping_info.bridge_ipv4 = br_v4_addr;
		mapping_info.subnet_mask = br_v4_mask;
		mapping_info.master_if_index = master_ifi_index;
		config->add_dummy_vlan_mapping(master_dev_name, iface_name, if_index);
		config->add_bridge_vlan_mapping(&mapping_info);
		mapping_info.status = 1;
		config->add_bridge_vlan_mapping(&mapping_info);
	}
	else
	{
		IPACM_LOG(IPACM_LOG_DEBUG, "bridge mapping is already present for vid %d with %s\n",
		          mapping_info.vlan_id, mapping_info.bridge_name);
	}
}
