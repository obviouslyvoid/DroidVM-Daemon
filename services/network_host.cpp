// SPDX-License-Identifier: GPL-3.0-or-later
#include "network_host.h"
#include "store/network_config.h"
#include <algorithm>
#include <net/if.h>
#include <unistd.h>

namespace droidvm {
namespace {
void access(const CallContext& caller) {
    if (!caller.authenticated) throw ServiceError(ErrorCode::unauthenticated, "Authentication required");
    if (!caller.administrator || caller.principal.empty())
        throw ServiceError(ErrorCode::permission_denied, "Administrator permission required");
}
// Non-root SELinux contexts (e.g. Android shell uid=2000) cannot read /sys/class/net/*/uevent,
// while AF_NETLINK dumps (netbox link-list / addr-list) succeed. Synthesize HostInterface rows
// from netlink link metadata so WebUI LAN discovery still works without root.
std::vector<network::HostInterface> interfaces_from_links(const Json::Value& links) {
    std::vector<network::HostInterface> out;
    if (!links.isArray()) return out;
    for (const auto& link : links) {
        if (!link.isObject()) continue;
        const auto name = config::string(link, "ifname");
        if (name.empty()) continue;
        const auto oper = config::string(link, "operstate");
        const auto kind = config::string(link, "kind");
        const auto master = config::string(link, "master");
        const auto mac = config::string(link, "address");
        network::HostInterface row;
        row.name = name;
        row.index = if_nametoindex(name.c_str());
        row.up = (oper == "UP" || oper == "up");
        row.leaf = master.empty();
        row.bridge = (kind == "bridge");
        row.tun = (kind == "tun");
        row.cellular = name.starts_with("rmnet") || name.starts_with("ccmni") || name.starts_with("wwan");
        row.virtual_device = (kind == "vlan" || kind == "vxlan" || kind == "gretap" || kind == "erspan"
            || kind == "dummy" || kind == "ifb" || kind == "veth");
        row.wireless = name.starts_with("wlan") || name.starts_with("swlan") || name.starts_with("ap")
            || kind == "wlan" || kind == "wireless";
        row.physical = name.starts_with("eth") || name.starts_with("en");
        row.ethernet = name != "lo" && !mac.empty() && mac != "00:00:00:00:00:00";
        out.push_back(std::move(row));
    }
    return out;
}
}
Json::Value NetworkHostService::uplinks(const CallContext& caller) const {
    access(caller);
    try { return network::UplinkSnapshot::scan().picker(); }
    catch (const ServiceError&) {
        if (geteuid() == 0) throw;
        Json::Value result;
        result["identifiers"] = Json::Value(Json::arrayValue);
        result["devices"] = Json::Value(Json::arrayValue);
        return result;
    }
}
Json::Value NetworkHostService::addresses(const CallContext& caller) const {
    access(caller);
    const auto links = netbox_.links();
    return network::host_addresses(links, netbox_.addresses());
}
network::HostNetworkSnapshot NetworkHostService::snapshot(const CallContext& caller) const {
    access(caller);
    network::HostNetworkSnapshot result;
    const auto by_name = [](const auto& left, const auto& right) { return left.name < right.name; };
    bool sysfs_ok = true;
    try {
        result.interfaces = network::UplinkSnapshot::scan().interfaces();
    } catch (const ServiceError&) {
        if (geteuid() == 0) throw;
        sysfs_ok = false;
    }
    result.links = netbox_.links();
    result.addresses = netbox_.addresses();
    if (!sysfs_ok) {
        result.interfaces = interfaces_from_links(result.links);
        std::sort(result.interfaces.begin(), result.interfaces.end(), by_name);
        return result;
    }
    auto after = network::UplinkSnapshot::scan().interfaces();
    std::sort(result.interfaces.begin(), result.interfaces.end(), by_name);
    std::sort(after.begin(), after.end(), by_name);
    if (result.interfaces != after)
        throw ServiceError(ErrorCode::unavailable, "Host interfaces changed during discovery");
    return result;
}
Json::Value NetworkHostService::available_interfaces(const CallContext& caller) const {
    access(caller);
    Json::Value result(Json::arrayValue);
    // Preserve LinuxNetwork.listAvailableInterfaces' legacy fields/filtering.
    // A failed discovery is an error, not a successful empty interface list.
    for (const auto& link : netbox_.links()) {
        if (!link["ifname"].isString() || !link["kind"].isString() || !link["operstate"].isString() || !link["master"].isString())
            throw ServiceError(ErrorCode::io_error, "netbox returned an invalid link description");
        const auto name = link["ifname"].asString();
        if (name == "lo" || link["kind"] == "bridge") continue;
        auto state = link["operstate"].asString();
        for (auto& ch : state) if (ch >= 'a' && ch <= 'z') ch -= 'a' - 'A';
        Json::Value row;
        row["name"] = name; row["state"] = state; row["master"] = link["master"];
        result.append(std::move(row));
    }
    return result;
}
}
