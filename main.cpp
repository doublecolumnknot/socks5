/* made with love */

#include "layer4.cpp"
#include "socks5.cpp"

auto main() noexcept -> int
{
	/* passes in an std::function */
	n_l4::init_server(n_socks5::handle);

	return 0;
}

