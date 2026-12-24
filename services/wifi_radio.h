// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "common/fd.h"
#include <json/json.h>
#include <chrono>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <vector>

namespace droidvm {
// One way of controlling the phone's Wi-Fi radio. Requests and events are the
// JSON objects of crosvm's virtual Wi-Fi card
// (devices/src/usb/backend/wifi_backend/radio.rs). Used from one thread.
class WifiBackend {
public:
    virtual ~WifiBackend() = default; // gives the radio back to the phone
    virtual int fd() const = 0; // readable when handle() has something to do
    virtual void request(const Json::Value& message) = 0;
    // Called when fd() is readable and at least once a second. Throws when the
    // radio is gone, which replaces the backend.
    virtual std::vector<Json::Value> handle() = 0;
};
// Serves one VM's Wi-Fi card for as long as the object lives.
class WifiRadio {
public:
    enum class Mode { none, framework, supplicant };
    struct Hooks {
        std::function<Mode()> mode; // who controls the radio right now
        std::function<std::unique_ptr<WifiBackend>(Mode)> open; // may throw
        std::function<void(const std::string&)> log; // never receives names or keys
        std::chrono::milliseconds reopen = std::chrono::seconds(5);
        // How long the phone stays on the guest's network after the guest left
        // it: switching networks is a disconnect followed by a connect.
        std::chrono::milliseconds linger = std::chrono::seconds(5);
    };
    WifiRadio(std::string socket_path, Hooks hooks); // listening once constructed
    ~WifiRadio();
    WifiRadio(const WifiRadio&) = delete;
    WifiRadio& operator=(const WifiRadio&) = delete;
private:
    const std::string path_;
    const Hooks hooks_;
    Fd listener_, wake_;
    std::thread worker_;
    void run();
};
WifiRadio::Hooks wifi_radio_hooks(std::string apk, std::function<void(const std::string&)> log);

// The radio through a running wpa_supplicant; control is <session>/control/<interface>.
std::unique_ptr<WifiBackend> wifi_supplicant(const std::string& control);
// A request the card may send; everything else is dropped.
bool wifi_request_valid(const Json::Value& message);
// One wpa_supplicant "BSS" reply as a list entry; null for a network the card
// cannot describe to the guest.
Json::Value wifi_bss(const std::string& reply);
// wpa_supplicant's printf_encode() reversed.
std::string wifi_unescape(const std::string& text);
}
