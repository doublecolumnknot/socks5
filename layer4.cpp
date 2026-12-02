#ifndef SOCK_CUMKNOT999
#define SOCK_CUMKNOT999

#define WIN32_LEAN_AND_MEAN

#include <iostream>
#include <functional>
#include <thread>

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#pragma comment(lib, "Ws2_32.lib")

namespace n_l4
{
	WSADATA wsa{};

	int constexpr port = 1080;

	static bool init() noexcept
	{
		if(WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
		{
			std::cerr << "wsa startup err\n";
			return false;
		}

		return true;
	}

	static auto socket() noexcept -> SOCKET
	{
		SOCKET const fd_sock = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
		if(fd_sock == INVALID_SOCKET)
		{
			std::cerr << "socket creation err\n";
			WSACleanup();
			return INVALID_SOCKET;
		}

		return fd_sock;
	}

	static bool bind(SOCKET const fd_sock) noexcept
	{
		sockaddr_in laddr{};

		laddr.sin_family = AF_INET;
		laddr.sin_port = htons(port);
		laddr.sin_addr.s_addr = INADDR_ANY;

		if(::bind(fd_sock, reinterpret_cast<sockaddr*>(&laddr), sizeof(laddr)) == SOCKET_ERROR)
		{
			std::cerr << "bind err -> " << WSAGetLastError() << "\n";

			closesocket(fd_sock);
			WSACleanup();

			return false;
		}

		return true;
	}

	static bool listen(SOCKET const fd_sock) noexcept
	{
		if(::listen(fd_sock, SOMAXCONN) == SOCKET_ERROR)
		{
			std::cerr << "listen err\n";

			closesocket(fd_sock);
			WSACleanup();

			return false;
		}

		return true;
	}

	using f_client_handle = std::function<void(int const)>;
	static void accept(SOCKET const fd_sock, f_client_handle const& f_handle) noexcept
	{
		for(;;)
		{
			SOCKET const client_sock = ::accept(fd_sock, nullptr, nullptr);
			if(client_sock == INVALID_SOCKET)	
			{
				continue;
			}

			std::thread(f_handle, client_sock).detach();
		}


	}

	static bool init_server(f_client_handle const& f_handle) noexcept
	{
		if(!n_l4::init())
		{
			return false;
		}

		SOCKET const fd_sock = n_l4::socket();
		if(fd_sock == INVALID_SOCKET)
		{
			return false;
		}

		if(!n_l4::bind(fd_sock))
		{
			return false;
		}

		if(!n_l4::listen(fd_sock))
		{
			return false;
		}

		n_l4::accept(fd_sock, f_handle);

		closesocket(fd_sock);
		WSACleanup();


		return true;
	}
}

#endif
