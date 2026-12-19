#pragma once
#include "ext/zygisk.hpp"
#include <cstdint>
#include <vector>
namespace hma_uid::policy {
// Bootstrap only in system_server; clients never use Zygisk's write-based RPC.
bool bootstrap(zygisk::Api* api) noexcept;
bool read_rules(int uid, std::vector<uint32_t>& result);
bool query(uint32_t uid, std::vector<uint32_t>& result) noexcept;
int open_notification() noexcept;
void companion_entry(int client);
}
