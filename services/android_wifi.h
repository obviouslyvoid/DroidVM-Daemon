// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <json/json.h>
#include <chrono>
#include <memory>
#include <optional>
#include <string>

namespace droidvm {
// Owned by the independent display sentinel. Preparation happens before Android
// is changed; start happens only after the old framework has exited.
class AndroidWifiSession {
public:
    virtual ~AndroidWifiSession() = default;
    virtual void start() = 0;
    // Keeps the connection alive and reconnects by itself; never blocks for long.
    // Empty when online, otherwise why the network is currently unavailable.
    virtual std::string check() = 0;
    virtual void stop() = 0;
};
Json::Value android_wifi_plan(); // null when no Wi-Fi interface is associated
std::unique_ptr<AndroidWifiSession> android_wifi_prepare(const Json::Value& plan);
// Restrict the persisted supplicant configuration to one unambiguous SSID.
// Never returns credentials, and never includes configuration text in errors.
#ifndef _WIN32
// Removes session directories that a crash or a power loss left in root: they hold a copy of
// the phone's Wi-Fi password. A running session keeps its own locked. Returns how many went.
int android_wifi_remove_stale(const std::string& root = "/data/local/tmp");
#endif
bool android_wifi_config_matches(const std::string& config, const std::string& ssid);
bool android_wifi_lease_matches(const Json::Value& plan, const std::string& event, unsigned& lease);

struct AndroidWifiLease { std::string ip, gateway; int prefix = 0; };
// A DHCP script event on a network that a guest chose; empty unless it is a usable lease.
std::optional<AndroidWifiLease> android_wifi_guest_lease(const std::string& event);

// What AndroidWifiKeeper needs from the host. Any call may throw.
class AndroidWifiLink {
public:
    using Time = std::chrono::steady_clock::time_point;
    virtual ~AndroidWifiLink() = default;
    virtual Time now() = 0;
    virtual bool supplicant_alive() = 0;
    // A VM's Wi-Fi card chose another network (services/wifi_radio.h).
    virtual bool guest_network() { return false; }
    // While it does, the phone takes an address there, for VMs behind NAT.
    virtual void serve_guest() {}
    virtual void restore_address() {} // back to the original one
    virtual void launch_supplicant() = 0;
    virtual bool select_network() = 0; // false while the supplicant is not ready
    virtual void disconnect() = 0;
    virtual bool associated() = 0; // with the original network
    virtual bool address_present() = 0;
    virtual bool dhcp_alive() = 0;
    virtual void launch_dhcp() = 0;
    virtual void stop_dhcp() = 0;
    virtual std::optional<std::string> lease_event() = 0; // a new DHCP script event
};
// Decides how to recover a lost connection. A VM must survive losing Wi-Fi, so
// every failure leads to another attempt. The address and routes stay in place
// throughout, but are not used on a network that will not confirm them.
class AndroidWifiKeeper {
public:
    AndroidWifiKeeper(AndroidWifiLink& link, Json::Value plan) : link_(link), plan_(std::move(plan)) {}
    void connected(unsigned lease); // association (and DHCP lease, if any) confirmed
    std::string check();
private:
    using Time = AndroidWifiLink::Time;
    AndroidWifiLink& link_;
    Json::Value plan_;
    bool guest_ = false;
    bool selected_ = false, associated_ = false, confirmed_ = false;
    std::string held_; // set while deliberately disconnected
    std::optional<Time> retry_at_, relaunch_at_, dhcp_at_, confirm_by_;
    Time lease_until_{};
    std::string step();
    std::string hold(const std::string& why);
};
}
