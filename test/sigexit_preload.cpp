// Preloaded into the daemon binaries by the tests: turns SIGTERM and SIGINT
// into a normal exit(), so that the coverage data of a daemon that otherwise
// runs forever is written when the test stops it.
#include <csignal>
#include <cstdlib>

namespace
{

void onTerminate(int /*signal*/)
{
    std::exit(0);
}

__attribute__((constructor)) void installHandlers()
{
    std::signal(SIGTERM, onTerminate);
    std::signal(SIGINT, onTerminate);
}

} // namespace
