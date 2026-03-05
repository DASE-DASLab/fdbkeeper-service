#pragma once

#include <memory>
#include <string>

#include "backend/IKeeperBackend.h"

namespace zk
{

class BackendFactory
{
public:
    static std::unique_ptr<IKeeperBackend> create(const std::string & type, std::string & error);
};

} // namespace zk
