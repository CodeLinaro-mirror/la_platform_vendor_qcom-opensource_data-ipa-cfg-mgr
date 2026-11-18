/*
 * Copyright (c) 2013-2021, The Linux Foundation. All rights reserved.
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
	IPACM_Defs.h

	@brief
	This file implements the common definitions amon all ifaces.

	@Author
	Skylar Chang

*/
#ifndef IPA_CM_DEFS_H
#define IPA_CM_DEFS_H

#include <unistd.h>
#include <fcntl.h>
#include <linux/msm_ipa.h>
#include "IPACM_Log.h"

#ifdef USE_GLIB
#include <glib.h>
#define strlcpy g_strlcpy
#define strlcat g_strlcat
#endif

extern "C"
{
#include <libnetfilter_conntrack/libnetfilter_conntrack.h>
#include <libnetfilter_conntrack/libnetfilter_conntrack_tcp.h>
}

#define IF_NAME_LEN 16
#define IPA_MAX_FILE_LEN  64
#define IPA_IFACE_NAME_LEN 16
#define IPA_ALG_PROTOCOL_NAME_LEN  10

#define IPA_WLAN_PARTIAL_HDR_OFFSET  0 // dst mac first then src mac
#define IPA_ODU_PARTIAL_HDR_OFFSET  8 // dst mac first then src mac
#define IPA_WLAN_PARTIAL_HDR_NAME_v4  "IEEE802_3_v4"
#define IPA_WLAN_PARTIAL_HDR_NAME_v6  "IEEE802_3_v6"
#define IPA_DUMMY_ETH_HDR_NAME_v6     "ETH_dummy_v6"
#define IPA_WAN_PARTIAL_HDR_NAME_v4  "IEEE802_3_STA_v4"
#define IPA_WAN_PARTIAL_HDR_NAME_v6  "IEEE802_3_STA_v6"
#define IPA_ETH_HDR_NAME_v4  "IPACM_ETH_v4"
#define IPA_ETH_HDR_NAME_v6  "IPACM_ETH_v6"
#define IPA_ODU_HDR_NAME_v4  "IPACM_ODU_v4"
#define IPA_ODU_HDR_NAME_v6  "IPACM_ODU_v6"
#define IPA_IF_SOCKSv5_NAME  "IPACM_SOCKSv5"

#define IPA_MAX_IFACE_ENTRIES 30 /* current: 15 rmnet + 4 wlan + bridge+ eth+ rndis + ecm.*/
#define IPA_MAX_ALG_ENTRIES 20
#define IPA_MAX_RM_ENTRY 9

#define IPV4_ADDR_LINKLOCAL 0xA9FE0000
#define IPV4_ADDR_LINKLOCAL_MASK 0xFFFF0000

#define V4_DEFAULT_ROUTE_TABLE_NAME  "ipa_dflt_rt"
#define V4_LAN_ROUTE_TABLE_NAME  "COMRTBLLANv4"
#define V4_WAN_ROUTE_TABLE_NAME  "WANRTBLv4"
#define WAN_DL_ROUTE_TABLE_NAME "ipa_dflt_wan_rt"
#define V6_COMMON_ROUTE_TABLE_NAME  "COMRTBLv6"
#define V6_WAN_ROUTE_TABLE_NAME  "WANRTBLv6"
#define V4_ODU_ROUTE_TABLE_NAME  "ODURTBLv4"
#define V6_ODU_ROUTE_TABLE_NAME  "ODURTBLv6"

#define WWAN_QMI_IOCTL_DEVICE_NAME "/dev/wwan_ioctl"
#define IPA_DEVICE_NAME "/dev/ipa"
#define MAX_NUM_PROP 2
#define ETH_INTF "eth0"
#define ETH1_INTF "eth1"
#define RNDIS_INTF "rndis0"
#define ECM_INTF "ecm0"
#define WLAN_INTF "wlan"

#ifndef FEATURE_IPA_V3
#define IPA_MAX_FLT_RULE 50
#else
#define IPA_MAX_FLT_RULE 100
#endif

#define IPA_MAX_SOCKS_FLT_RULE 20

#define TCP_FIN_SHIFT 16
#define TCP_SYN_SHIFT 17
#define TCP_RST_SHIFT 18
#define MAX_CMD_SIZE 100
#define DUMMY_VLAN_ID_BASE 4096

#define IPACM_L2TP_DISABLE 0
#define IPACM_L2TP 1
#define IPACM_L2TP_E2E 2
/*---------------------------------------------------------------------------
										Return values indicating error status
---------------------------------------------------------------------------*/

#define IPACM_SUCCESS                0         /* Successful operation   */
#define IPACM_FAILURE               -1         /* Unsuccessful operation */

#define IPACM_IP_NULL (ipa_ip_type)0xFF
#define IPACM_INVALID_INDEX (ipa_ip_type)0xFF



#define ETH_IFACE_INDEX_LEN 10
#define VLAN_TPID_SIZE 2
#define VLAN_VID_MASK 0x0FFF
#define VLAN_PRI_MASK 0xE000

#define IPA_MAX_NUM_WIFI_CLIENTS  32
#define IPA_MAX_NUM_WAN_CLIENTS  10
#define IPA_MAX_NUM_VLAN_CLIENTS 32
#define IPA_MAX_NUM_ETH_CLIENTS  15
#define IPA_MAX_NUM_AMPDU_RULE  15
#define IPA_MAC_ADDR_SIZE  6
#define IPA_IPV6_ADDR_SIZE_IN_WORDS 4
#define IPA_MAX_NUM_OFFLOAD_VLANS 15
/* mbb reconstructor not able to associate vlan to bridge0, need one more */
#define IPA_MAX_NUM_BRIDGES (IPA_MAX_NUM_OFFLOAD_VLANS + 1)
#define IPA_MAX_NUM_SW_PDNS IPA_MAX_PDN_NUM
#define IPA_MAX_NUM_HW_PDNS IPA_MAX_PDN_NUM
#ifdef FEATURE_VLAN_MPDN
/* mbb reconstructor not able to associate vlan to bridge0, need one more */
#define IPA_MAX_PRIVATE_SUBNET_ENTRIES (IPA_MAX_NUM_OFFLOAD_VLANS + 1)
#define IPA_MAX_MTU_ENTRIES IPA_MAX_NUM_HW_PDNS
#define IPA_MAX_IPV6_PREFIX_FLT_RULE IPA_MAX_NUM_HW_PDNS
#else
#define IPA_MAX_PRIVATE_SUBNET_ENTRIES 3
#define IPA_MAX_IPV6_PREFIX_FLT_RULE  1
#define IPA_MAX_MTU_ENTRIES 1
#endif
#define DEFAULT_MTU_SIZE 1500
#define IPA_L2TP_UDP_DEFAULT_MTU_SIZE 1422 /* 1500 - (IPv6(40) + UDP (8) + L2TP (16) + ETH (14)). */
#define IPV4_HEADER_SIZE 20
#define IPV6_HEADER_SIZE 40

#ifdef FEATURE_VLAN_MPDN
#define IPA_MAX_IPV6_PREFIX_FLT_RULE IPA_MAX_NUM_HW_PDNS
#define IPA_MAX_IPV6_NO_OFFLOAD_PREFIX_FLT_RULE IPA_MAX_NUM_SW_PDNS
#else
/* support only default PDN */
#define IPA_MAX_IPV6_PREFIX_FLT_RULE 1
#endif

#define IPV6_NUM_ADDR 3

#define IPA_MAX_ACTIVE_LAN_IFACE 2
#define IPA_MAX_ACTIVE_WLAN_IFACE 4
#define IPA_MAX_NAT_IFACE (IPA_MAX_ACTIVE_LAN_IFACE*IPA_MAX_NUM_OFFLOAD_VLANS+ \
	IPA_MAX_ACTIVE_LAN_IFACE + IPA_MAX_ACTIVE_WLAN_IFACE + IPA_MAX_NUM_SW_PDNS)

#define IPA_DUMMY_PREFIX 0xFFFFFFFF

#if defined(FEATURE_L2TP)
#define MAX_L2TP_TUNNEL 2
#define MAX_L2TP_SESSION 4
#endif

#define DUMMY_VLAN_ID_BASE 4096
#define BRIDGE_0 "bridge0"

#define IPA_MAX_NUM_PROPS 5

/* IPv6 multicast MAC prefix: 33:33:xx:xx:xx:xx */
#define IPV6_MCAST_MAC_BYTE0  0x33
#define IPV6_MCAST_MAC_BYTE1  0x33
/* IPv4 multicast MAC prefix: 01:00:5e:xx:xx:xx */
#define IPV4_MCAST_MAC_BYTE0  0x01
#define IPV4_MCAST_MAC_BYTE1  0x00
#define IPV4_MCAST_MAC_BYTE2  0x5e

#define IS_IPV6_MCAST_MAC(mac) \
	((mac)[0] == IPV6_MCAST_MAC_BYTE0 && (mac)[1] == IPV6_MCAST_MAC_BYTE1)
#define IS_IPV4_MCAST_MAC(mac) \
	((mac)[0] == IPV4_MCAST_MAC_BYTE0 && (mac)[1] == IPV4_MCAST_MAC_BYTE1 && \
	 (mac)[2] == IPV4_MCAST_MAC_BYTE2)
#ifdef FEATURE_IPA_ANDROID
/* skip multicast addresses (ff00::/8), e.g. NDP/NS solicited-node neighbors */
#define IS_IPV6_MCAST_ADDR(addr) 											 \
        ( AF_INET6 == (addr).ss_family && ((unsigned char)(addr).__data[0]) == 0xFF )
#else
/* skip multicast addresses (ff00::/8), e.g. NDP/NS solicited-node neighbors */
#define IS_IPV6_MCAST_ADDR(addr) 											 \
        ( AF_INET6 == (addr).ss_family && ((unsigned char)(addr).__ss_padding[0]) == 0xFF )
#endif

/* Max number of immediate peer ULA address cache */
#define IPA_MAX_NUM_PEER_ULA 32
#if defined(FEATURE_L2TP)
#define L2TP_BRIDGE_VLAN_ID_START 4096
#endif

extern bool ipacm_restarted;

#ifndef IPA_MAX_WLAN_STA_IFACES
#define IPA_MAX_WLAN_STA_IFACES 2
#endif
/*===========================================================================
										 GLOBAL DEFINITIONS AND DECLARATIONS
===========================================================================*/
typedef enum
{
	IPA_CFG_CHANGE_EVENT,                 /* NULL */
	IPA_PRIVATE_SUBNET_CHANGE_EVENT,          /* ipacm_event_data_fid */
	IPA_FIREWALL_CHANGE_EVENT,                /* NULL */
	IPA_SWALLOW_CHANGE_EVENT,                 /* NULL */
	IPA_SWALLOW_PDN_UPDATE,                   /* NULL */
	IPA_LINK_UP_EVENT,                        /* ipacm_event_data_fid */
	IPA_LINK_DOWN_EVENT,                      /* ipacm_event_data_fid */
	IPA_USB_LINK_UP_EVENT,                    /* ipacm_event_data_fid */
	IPA_BRIDGE_LINK_UP_EVENT,                 /* ipacm_event_data_all */
	IPA_WAN_EMBMS_LINK_UP_EVENT,              /* ipacm_event_data_mac */
	IPA_ADDR_ADD_EVENT,                       /* ipacm_event_data_addr */
	IPA_ADDR_DEL_EVENT,                       /* no use */
	IPA_ROUTE_ADD_EVENT,                      /* ipacm_event_data_addr */
	IPA_ROUTE_DEL_EVENT,                      /* ipacm_event_data_addr */
	IPA_WAN_UPSTREAM_ROUTE_ADD_EVENT,         /* ipacm_event_data_fid */
	IPA_WAN_UPSTREAM_ROUTE_DEL_EVENT,         /* ipacm_event_data_fid */
	IPA_WLAN_AP_LINK_UP_EVENT,                /* ipacm_event_data_mac */
	IPA_WLAN_STA_LINK_UP_EVENT,               /* ipacm_event_data_mac */
	IPA_WLAN_LINK_DOWN_EVENT,                 /* ipacm_event_data_mac */
	IPA_WLAN_CLIENT_ADD_EVENT,                /* ipacm_event_data_mac */
	IPA_WLAN_CLIENT_ADD_EVENT_EX,             /* ipacm_event_data_wlan_ex */
	IPA_WLAN_CLIENT_DEL_EVENT,                /* ipacm_event_data_mac */
	IPA_WLAN_CLIENT_POWER_SAVE_EVENT,         /* ipacm_event_data_mac */
	IPA_WLAN_CLIENT_RECOVER_EVENT,            /* ipacm_event_data_mac */
	IPA_NEW_NEIGH_EVENT,                      /* ipacm_event_data_all */
	IPA_DEL_NEIGH_EVENT,                      /* ipacm_event_data_all */
	IPA_NEIGH_CLIENT_IP_ADDR_ADD_EVENT,       /* ipacm_event_data_all */
	IPA_NEIGH_CLIENT_IP_ADDR_DEL_EVENT,       /* ipacm_event_data_all */
	IPA_SW_ROUTING_ENABLE,                    /* NULL */
	IPA_SW_ROUTING_DISABLE,                   /* NULL */
	IPA_PROCESS_CT_MESSAGE,                   /* ipacm_ct_evt_data */
	IPA_PROCESS_CT_MESSAGE_V6,                /* ipacm_ct_evt_data */
	IPA_LAN_TO_LAN_NEW_CONNECTION,            /* ipacm_event_connection */
	IPA_LAN_TO_LAN_DEL_CONNECTION,            /* ipacm_event_connection */
	IPA_WLAN_SWITCH_TO_SCC,                   /* No Data */
	IPA_WLAN_SWITCH_TO_MCC,                   /* No Data */
	IPA_CRADLE_WAN_MODE_SWITCH,               /* ipacm_event_cradle_wan_mode */
	IPA_WAN_XLAT_CONNECT_EVENT,               /* ipacm_event_data_fid */
	IPA_TETHERING_STATS_UPDATE_EVENT,         /* ipacm_event_data_fid */
	IPA_NETWORK_STATS_UPDATE_EVENT,           /* ipacm_event_data_fid */
#ifdef FEATURE_IPACM_PER_CLIENT_STATS
	IPA_LAN_CLIENT_CONNECT_EVENT,             /* ipacm_event_data_mac */
	IPA_LAN_CLIENT_DISCONNECT_EVENT,          /* ipacm_event_data_mac */
	IPA_LAN_CLIENT_UPDATE_EVENT,              /* ipacm_event_data_mac */
#endif
	IPA_WAN_GW_ADDR_ADD_EVENT,                /* ipacm_event_data_addr */
	IPA_EXTERNAL_EVENT_MAX,

	IPA_WLAN_BRIDGE_UPDATE_EVENT,             /* ipacm_event_data_all */
	IPA_HANDLE_WAN_UP,                        /* ipacm_event_iface_up  */
	IPA_HANDLE_WAN_DOWN,                      /* ipacm_event_iface_up  */
	IPA_HANDLE_WAN_UP_V6,                     /* ipacm_event_iface_up */
	IPA_HANDLE_WAN_DOWN_V6,                   /* ipacm_event_iface_up */
	IPA_HANDLE_WAN_UP_TETHER,                 /* ipacm_event_iface_up_tehter */
	IPA_HANDLE_WAN_DOWN_TETHER,               /* ipacm_event_iface_up_tehter */
	IPA_HANDLE_WAN_UP_V6_TETHER,              /* ipacm_event_iface_up_tehter */
	IPA_HANDLE_WAN_DOWN_V6_TETHER,            /* ipacm_event_iface_up_tehter */
	IPA_HANDLE_WAN_ADDR_ADD_V6,               /* ipacm_event_iface_up */
	IPA_HANDLE_LAN_WLAN_UP,                   /* ipacm_event_iface_up */
	IPA_HANDLE_LAN_WLAN_UP_V6,                /* ipacm_event_iface_up */
	IPA_ETH_BRIDGE_IFACE_UP,                  /* ipacm_event_eth_bridge*/
	IPA_ETH_BRIDGE_IFACE_DOWN,                /* ipacm_event_eth_bridge*/
	IPA_ETH_BRIDGE_CLIENT_ADD,                /* ipacm_event_eth_bridge */
	IPA_ETH_BRIDGE_CLIENT_DEL,                /* ipacm_event_eth_bridge*/
	IPA_CLIENT_CROSS_PRC_CTX,                 /* ipacm_event_eth_bridge*/
	IPA_ETH_BRIDGE_WLAN_SCC_MCC_SWITCH,       /* ipacm_event_eth_bridge*/
#ifdef FEATURE_VLAN_MPDN
	IPA_ETH_BRIDGE_ADD_VLAN_ID,               /* ipacm_event_eth_bridge */
	IPA_ETH_BRIDGE_DEL_VLAN_ID,               /* ipacm_event_eth_bridge */
#endif
	IPA_LAN_DELETE_SELF,                      /* ipacm_event_data_fid */
#ifdef FEATURE_L2TP
	IPA_ADD_L2TP_CLIENT,                      /* ipacm_event_data_all */
	IPA_DEL_L2TP_CLIENT,                      /* ipacm_event_data_all */
#ifdef IPA_L2TP_TUNNEL_UDP
	IPA_ROUTE_DEL_L2TP_VLAN_EVENT,            /* ipacm_event_route_vlan */
	IPA_HANDLE_WAN_L2TP_VLAN_DOWN,            /* ipacm_event_route_vlan */
#endif
#endif
#ifdef FEATURE_VLAN_MPDN
	IPA_PREFIX_CHANGE_EVENT,                  /* ipacm_event_data_fid */
	IPA_ROUTE_ADD_VLAN_PDN_EVENT,             /* ipacm_event_route_vlan */
	IPA_HANDLE_WAN_VLAN_PDN_UP,               /* ipacm_event_vlan_pdn */
	IPA_HANDLE_WAN_VLAN_PDN_DOWN,             /* ipacm_event_vlan_pdn */
	IPA_NOTIFY_VLAN_UP,                       /* ipacm_event_data_vlan */
#endif
#ifdef FEATURE_SOCKSv5
	IPA_HANDLE_SOCKSv5_UP,                    /* ipacm_event_connection */
	IPA_HANDLE_SOCKSv5_READY,                 /* ipacm_event_connection */
	IPA_HANDLE_SOCKSv5_DOWN,                  /* NULL */
	IPA_ADD_SOCKSv5_CONN,                     /* ipa_socksv5_msg */
	IPA_DEL_SOCKSv5_CONN,                     /* ipa_socksv5_msg */
	IPA_UPDATE_SOCKSv5_v6_CONN,               /* NULL */
#endif
	IPA_ADD_BRIDGE_VLAN_PHY_INTF,
	IPA_ADD_BRIDGE_VLAN_BR_INTF,
	IPA_HANDLE_MACSEC_ADD,                    /* ipa_macsec_map */
	IPA_HANDLE_MACSEC_DEL,                    /* ipa_macsec_map */
	IPA_CLEAN_NEIGHBOR_CACHE,                 /* ipacm_event_data_all */
	IPA_LAN_CLIENT_ADD_EVENT,                 /* Add MAC based rule for lan2lan offload with static-ip */
	IPA_LAN_CLIENT_DEL_EVENT,                 /* Del MAC based rule for lan2lan offload with static-ip */
	IPA_IP_PASS_UPDATE_EVENT,                 /* ipacm_ip_pass_pdn_info */
	IPA_HANDLE_IP_PASS_PDN_INFO_UPDATE_EVENT, /* Handle ip pass pdn info update.*/
	IPA_QOS_RULE_ADD_EVENT,                   /* ipacm_qos_rule_add_event */
	IPA_QOS_RULE_DEL_EVENT,                   /* ipacm_qos_rule_del_event */
	IPA_QOS_RULE_FLUSH_EVENT,                 /* ipacm_qos_rule_flush_event */
	IPA_DUMMY_VLAN_DOWN_EVENT,               /* ipacm_event_route_vlan */
	IPA_NOTIFY_VLAN_DOWN,                     /* vlan_iface_info */
	IPA_CFG_WLAN_MODE_CHANGE_EVENT,           /* NULL */
	IPACM_EVENT_MAX
} ipa_cm_event_id;

typedef struct
{
	uint8_t num_rule;
	uint32_t rule_hdl[MAX_NUM_PROP];
} lan_to_lan_rt_rule_hdl;

typedef enum
{
	LAN_IF = 0,
	WLAN_IF,
	WAN_IF,
	VIRTUAL_IF,
	ETH_IF,
	EMBMS_IF,
	ODU_IF,
	UNKNOWN_IF
} ipacm_iface_type;

typedef enum
{
	ROUTER = 0,
	BRIDGE
} ipacm_cradle_iface_mode;

typedef enum
{
	FULL,
	INTERNET
} ipacm_wlan_access_mode;

typedef struct
{
	char bridge_name[IF_NAME_LEN];
	uint32_t bridge_netmask;
	uint32_t bridge_ipv4_addr;
	uint8_t bridge_mac[IPA_MAC_ADDR_SIZE];
	uint32_t associate_VID;
}ipacm_bridge;

struct query_nl_conntrack {
	bool is_ipv4;
	uint32_t ipv4_addr;
	bool is_ipv6;
	uint32_t ipv6_addr[4];
};

typedef struct
{
	struct nf_conntrack *ct;
	enum nf_conntrack_msg_type type;
}ipacm_ct_evt_data;

typedef struct
{
	char iface_name[IPA_IFACE_NAME_LEN];
	bool virtualIface;
	char physDevName[IPA_IFACE_NAME_LEN];
	ipacm_iface_type if_cat;
	ipacm_cradle_iface_mode if_mode;
	ipacm_wlan_access_mode wlan_mode;
	int netlink_interface_index;
} ipa_ifi_dev_name_t;

typedef struct
{
	uint32_t subnet_addr;
	uint32_t subnet_mask;
	uint8_t if_index;
	bool isCollisionSubnet;
} ipa_private_subnet;


typedef struct _ipacm_event_data_all
{
	enum ipa_ip_type iptype;
	int if_index;
	int master_if_index;
	uint32_t  ipv4_addr;
	uint32_t  ipv6_addr[4];
	uint8_t mac_addr[IPA_MAC_ADDR_SIZE];
	char iface_name[IPA_IFACE_NAME_LEN];
	uint16_t vlanID;
	bool is_mld_enabled;
#ifdef FEATURE_VLAN_MPDN
	ipacm_bridge *bridge;
#endif
} ipacm_event_data_all;

class IPACM_Lan;

typedef struct
{
	ipacm_cradle_iface_mode cradle_wan_mode;
} ipacm_event_cradle_wan_mode;

typedef struct
{
	IPACM_Lan *p_iface;
	ipa_ip_type iptype;
	uint8_t mac_addr[6];
	uint16_t VlanID;
	char iface_name[IPA_IFACE_NAME_LEN];
} ipacm_event_eth_bridge;

typedef struct
{
	enum ipa_ip_type iptype;
	uint32_t src_ipv4_addr;
	uint32_t dst_ipv4_addr;
	uint32_t src_ipv6_addr[4];
	uint32_t dst_ipv6_addr[4];
} ipacm_event_connection;

typedef struct _ipacm_event_data_fid
{

	char iface_name[IPA_IFACE_NAME_LEN];
	int if_index;
	bool mlo_enabled;
} ipacm_event_data_fid;

typedef struct
{
	ipacm_iface_type if_cat;
} ipacm_event_data_if_cat;

typedef struct
{
	uint16_t vlan_id;
} ipacm_event_data_vlan;

typedef struct _ipacm_event_data_iptype
{
	int if_index;
	int if_index_tether;
	enum ipa_ip_type iptype;
} ipacm_event_data_iptype;

/*Below structure first two members should be alligned
  with _ipacm_event_data_fid, As similar structure is
  first two members are used in Bridge.cpp event callback.
  */
typedef struct _ipacm_event_data_addr
{

	char iface_name[IPA_IFACE_NAME_LEN];
	int if_index;
	enum ipa_ip_type iptype;
	uint32_t  ipv4_addr_gw;
	uint32_t  ipv4_addr;
	uint32_t  ipv4_addr_mask;
	uint32_t  ipv6_addr[4];
	uint32_t  ipv6_addr_mask[4];
	uint32_t  ipv6_addr_gw[4];
	uint8_t is_default_backhaul_gw;
} ipacm_event_data_addr;


typedef struct _ipacm_event_data_mac
{
	int if_index;
	int ipa_if_cate;
	uint8_t mac_addr[IPA_MAC_ADDR_SIZE];
	char iface_name[IPA_IFACE_NAME_LEN];
} ipacm_event_data_mac;

typedef struct
{
	char iface_name[IPA_IFACE_NAME_LEN];
	int if_index;
	uint8_t num_of_attribs;
	struct ipa_wlan_hdr_attrib_val attribs[0];
} ipacm_event_data_wlan_ex;

typedef struct _ipacm_event_iface_up
{
	char ifname[IPA_IFACE_NAME_LEN];
	uint32_t ipv4_addr;
	uint32_t addr_mask;
	uint32_t ipv6_prefix[2];
	uint32_t ipv6_addr[4];
	bool is_sta;
	uint8_t xlat_mux_id;
	uint8_t mux_id;
	uint16_t vlanID;
}ipacm_event_iface_up;

typedef struct _ipacm_event_iface_up_tether
{
	int if_index_tether;
	uint32_t ipv6_prefix[2];
	bool is_sta;
}ipacm_event_iface_up_tehter;

typedef struct
{
	enum ipa_ip_type iptype;
	uint16_t VlanID;
	uint32_t wan_ipv4_addr;
	uint32_t wan_ipv6_prefix[2];
}ipacm_event_route_vlan;

typedef struct
{
	uint8_t enable;
	uint32_t pdn_ip_addr;
	uint16_t VlanID;
	uint8_t skip_nat;
	int if_index;
}ipacm_event_ip_pass_pdn_info;

typedef struct
{
	enum ipa_ip_type iptype;
	uint16_t VlanID;
	int mux_id;
	int ipv4_addr;
	uint32_t ipv6_prefix[2];
	bool is_xlat;
	uint8_t ip_pass_enable;
	uint32_t ip_pass_dummy_ip;
	uint8_t ip_pass_skip_nat;
}ipacm_event_vlan_pdn;

typedef enum
{
	Q6_WAN = 0,
	WLAN_WAN,
	ECM_WAN,
	IFACE_MAX
} ipacm_wan_iface_type;

typedef enum
{
	NEIGH_CLIENT_ADD = 0,
	NEIGH_CLIENT_DEL,
	NEIGH_CLIENT_DEL_PREFIX,
	POST_NEIGH_CLIENT_IP_ADD_EVT,
	POST_NEIGH_CLIENT_IP_DEL_EVT,
	POST_LAN_CLIENT_ADD_EVT,
	POST_LAN_CLIENT_DEL_EVT
} ipacm_neigh_cache_ops_type;

typedef struct _ipacm_ifacemgr_data
{
	int if_index;
	int ipa_interface_index;
	ipacm_wan_iface_type if_type;
	uint8_t mac_addr[IPA_MAC_ADDR_SIZE];
	char iface_name[IPA_IFACE_NAME_LEN];
	bool mlo_enabled;
}ipacm_ifacemgr_data;

struct ipa_vlan_iface_info
{
		char name[IPA_RESOURCE_NAME_MAX];
		uint16_t vlan_id;
#define IPACM_RESTART_FUNCTIONALITY
		uint8_t add_vlan_done;
#define IPA_VLAN_PRIORITY
		uint8_t priority;
		uint16_t vlan_interface_index;
		uint8_t off_path;
};

struct vlan_iface_info
{
	char vlan_iface_name[IPA_RESOURCE_NAME_MAX];
	char lower_iface_name[IPA_RESOURCE_NAME_MAX];
	uint16_t vlan_id;
	uint32_t vlan_iface_ipv6_addr[4];
#ifdef IPA_VLAN_PRIORITY
	uint8_t priority;
#endif
	uint16_t vlan_interface_index;
	uint8_t vlan_client_mac[IPA_MAX_NUM_PEER_ULA][6];
	uint32_t vlan_client_ipv6_addr[IPA_MAX_NUM_PEER_ULA][4];
};

struct l2tp_vlan_mapping_info
{
	/* the following are l2tp iface info (name, session id) */
	uint32_t l2tp_tunnel_id;
	char l2tp_iface_name[IPA_RESOURCE_NAME_MAX];
	uint32_t l2tp_session_id;
	/* Add support for L2TP over UDP. */
#ifdef IPA_L2TP_TUNNEL_UDP
	enum ipa_l2tp_tunnel_type tunnel_type;
	uint16_t src_port;
	uint16_t dst_port;
	uint16_t mtu;
#endif
	/* the following are mdm vlan iface info (name, vlan id, ipv6 addr) */
	char vlan_iface_name[IPA_RESOURCE_NAME_MAX];
	uint16_t vlan_id;
	uint32_t vlan_iface_ipv6_addr[4];
	/* the following are MIB3 vlan client info (mac, ipv6 addr) */
	uint8_t vlan_client_mac[6];
	uint32_t vlan_client_ipv6_addr[4];
	/* the following is MIB3 l2tp client info (mac) */
	uint8_t l2tp_client_mac[6];
	/* Add dummy bridge info */
#ifdef IPA_L2TP_TUNNEL_UDP
	char l2tp_bridge_iface_name[IPA_RESOURCE_NAME_MAX];
	uint32_t l2tp_bridge_vlan_id;
#endif
	bool is_session_info_updated;
	uint32_t vlan_client_ipv6_gw_addr[4];
};

struct ipa_bridge_vlan_mapping_info {
		char bridge_name[IPA_RESOURCE_NAME_MAX];
		uint8_t lan2lan_sw;
		uint16_t vlan_id;
		uint32_t bridge_ipv4;
		uint32_t subnet_mask;
		int master_if_index;
		uint8_t status;
};

struct bridge_vlan_mapping_info
{
	char bridge_iface_name[IPA_RESOURCE_NAME_MAX];
	uint32_t bridge_associated_VID;
	uint32_t bridge_ipv4;
	uint32_t subnet_mask;
	uint8_t lan2lan_sw;
	int bridge_if_index;
	uint8_t status;
};

struct l2tp_client_info
{
	char client_iface_name[IPA_IFACE_NAME_LEN];
};

struct l2tp_client_gw_info
{
	char client_iface_name[IPA_IFACE_NAME_LEN];
	uint8_t client_mac[6];
	uint32_t client_ipv6_addr[4];
	uint32_t client_ipv6_gw_addr[4];
};

struct l2tp_tunnel_info
{
	enum ipa_l2tp_tunnel_type tunnel_type;
	uint32_t l2tp_tunnel_id;
	uint16_t src_port;
	uint16_t dst_port;
	uint32_t src_ipv6_addr[4];
	uint32_t dst_ipv6_addr[4];
};

struct l2tp_session_info
{
	char l2tp_iface_name[IPA_IFACE_NAME_LEN];
	uint32_t l2tp_session_id;
	uint32_t l2tp_tunnel_id;
};

#ifdef FEATURE_SOCKSv5
struct socksv5_conn_info
{
	ipa_socksv5_msg conn_info;
	/* v6-ct handles */
	/* v4-nat handles */
};

struct rmnet_mux_id_info
{
	char iface_name[IPA_IFACE_NAME_LEN];
	uint32_t ipv4_addr;
	uint8_t mux_id;
};
#endif

enum qos_param_type {
	IP_TUP,
	MAC,
	VLAN,
	PCP,
	DSCP
};

struct ip_tuple {
		uint32_t src_ip_addr;
		uint32_t src_sub_mask;
		uint32_t dst_ip_addr;
		uint32_t dst_sub_mask;

		uint16_t sport_start;
		uint16_t sport_end;
		uint16_t dport_start;
		uint16_t dport_end;
		uint8_t protocol;

		uint32_t src_v6_ip_addr[4];
		uint32_t src_v6_sub_mask[4];
		uint32_t dst_v6_ip_addr[4];
		uint32_t dst_v6_sub_mask[4];

		uint16_t vlan_count;
		uint16_t vlan_id;
};

typedef enum {
	IPACM_CMD_QUEUE_THREAD,
	IPACM_NETLINK_THREAD,
#ifndef FEATURE_IPA_ANDROID
	IPACM_MONITOR_THREAD,
#endif
	IPACM_IPA_DRIVER_THREAD,
	IPACM_L2TP_THREAD,
	IPACM_NETLINKS_QUERY_THREAD,
	IPACM_CHILD_THREADS_MAX
}ipacm_child_thread_names;

#endif /* IPA_CM_DEFS_H */
