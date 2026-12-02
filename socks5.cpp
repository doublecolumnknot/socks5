/* lazily written for now. cleaning up in progress */

#ifndef SOCKS5_9192
#define SOCKS5_9192

#define WIN32_LEAN_AND_MEAN

#include <iostream>
#include <cstring>
#include <array>
#include <vector>
#include <optional>
#include <functional>
#include <unordered_map>

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#pragma comment(lib, "Ws2_32.lib")

namespace n_socks5
{
	namespace constants::auth
	{
		int constexpr no_auth = 0x00;
		int constexpr gssapi = 0x01;
		int constexpr usrpwd = 0x02;
		int constexpr fail = 0xFF;
	}

	int constexpr version = 0x05;

	std::string_view constexpr USERNAME = "cum";
	std::string_view constexpr PASSWORD = "knot";

	/* just cast in here and take in a template */
	static bool recv_full(SOCKET const s, char* data, int const size) noexcept
	{
		int received = 0;
		while(received < size)
		{
			int n = recv(s, data + received, size - received, 0);
			if(n <= 0)
			{
				return false;
			}

			received += n;
		}
		return true;
	}

	bool send_full(SOCKET const s, const char* data, int const size)
	{
		int sent = 0;
		while(sent < size)
		{
			int n = send(s, data + sent, size - sent, 0);
			if(n <= 0)
			{
				return false;
			}

			sent += n;
		}
		return true;
	}

	static void reply(SOCKET const client_sock, unsigned char const uc_reply_field) noexcept
	{
		char constexpr ver = 0x05;
		char const rep = static_cast<char>(uc_reply_field);
		char constexpr rsv = 0x00;
		char constexpr atyp = 0x01;
		char constexpr bnd_addr[] = {0x00, 0x00, 0x00, 0x00};
		char constexpr bnd_port = 0x00;

		int constexpr reply_len = 10;
		char const reply_payload[reply_len] = 
		{
			ver, rep, rsv, atyp,
			bnd_addr[0], bnd_addr[1], bnd_addr[2], bnd_addr[3], bnd_addr[4],
			bnd_port
		};

		send_full(client_sock, reply_payload, sizeof(reply_payload));
	}

	namespace auth
	{

		int constexpr part_header_len = 2;
		static auto ver_nmethods(SOCKET const client_sock) noexcept -> std::array<unsigned char, part_header_len>
		{
			std::array<unsigned char, part_header_len> header;
			if(!recv_full(client_sock, reinterpret_cast<char*>(header.data()), part_header_len))
			{
				return {};
			}

			return header;
		}


		static auto methods(SOCKET const client_sock, std::array<unsigned char, part_header_len> const& header) noexcept -> std::vector<unsigned char>
		{
			int const header_version = header[0];
			int const header_nmethods = header[1];


			if(header_version != n_socks5::version || header_nmethods == constants::auth::no_auth)
			{
				return {};

			}
			std::vector<unsigned char> v_methods(header_nmethods);

			if(!recv_full(client_sock, reinterpret_cast<char*>(v_methods.data()), static_cast<int>(v_methods.size())))
			{
				return {};
			}

			return v_methods;
		}

		static bool method_reply(SOCKET const client_sock, std::vector<unsigned char> const& v_methods) noexcept
		{
			bool includes_pwd = false;
			for(unsigned char const method : v_methods)
			{
				if(method == constants::auth::usrpwd)
				{
					includes_pwd = true;
				}
			}


			int constexpr method_reply_len = 2;
			const char method_reply[method_reply_len] =
			{
				n_socks5::version, static_cast<char>(includes_pwd ? constants::auth::usrpwd : constants::auth::fail)
			};

			if(!includes_pwd)
			{
				return false;
			}

			if(!send_full(client_sock, method_reply, method_reply_len))
			{
				return false;

			}

			return true;
		}
	}


	namespace auth::userpwd
	{
		static bool version(SOCKET const client_sock) noexcept
		{
			int constexpr version_length = 1;
			unsigned char version[version_length];
			if(!recv_full(client_sock, reinterpret_cast<char*>(version), version_length))
			{
				return false;
			}

			if(version[0] != 0x01)
			{
				return false;
			}

			return true;
		}

		static auto username(SOCKET const client_sock) noexcept -> std::string
		{
			int constexpr username_len_len = 1;
			unsigned char username_len = 0;
			if(!recv_full(client_sock, reinterpret_cast<char*>(&username_len), username_len_len))
			{
				return {};
			}

			std::string user(username_len, '\0');
			//if(!username_len && !recv_full(client_sock, user.data(), username_len))
			if(!recv_full(client_sock, user.data(), username_len))
			{
				return {};
			}

			return user;
		}

		static auto password(SOCKET const client_sock) noexcept -> std::string
		{
			int constexpr pwd_len_len = 1;
			unsigned char pwd_len = 0;
			if(!recv_full(client_sock, reinterpret_cast<char*>(&pwd_len), pwd_len_len))
			{
				return {};
			}

			std::string pwd(pwd_len, '\0');
			//if(pwd_len && !recv_full(client_sock, pwd.data(), pwd_len))
			if(!recv_full(client_sock, pwd.data(), pwd_len))
			{
				return {};
			}

			return pwd;
		}

		static bool response(SOCKET const client_sock, bool const ok) noexcept
		{
			int constexpr version = 0x01;

			int constexpr auth_success = 0x00;
			int constexpr auth_fail = 0x01;


			int constexpr reply_length = 2;
			const char auth_reply[reply_length] =
			{
				version, static_cast<char>(ok ? auth_success : auth_fail)
			};

			if(!send_full(client_sock, auth_reply, reply_length))
			{
				return false;
			}

			return true;

		}
	}



	static bool authenticate(SOCKET const client_sock) noexcept
	{
		std::array<unsigned char, auth::part_header_len> header = auth::ver_nmethods(client_sock);;
		if(header.empty())
		{
			return false;
		}

		std::vector<unsigned char> v_methods = auth::methods(client_sock, header);
		if(v_methods.empty())
		{
			return false;
		}

		if(!auth::method_reply(client_sock, v_methods))
		{
			return false;
		}


		if(!auth::userpwd::version(client_sock))
		{
			return false;
		}

		std::string const user = auth::userpwd::username(client_sock);
		if(user.empty())
		{
			return false;
		}

		std::string const pwd = auth::userpwd::password(client_sock);
		if(pwd.empty())
		{
			return false;
		}

		bool ok = (user == USERNAME && pwd == PASSWORD);

		if(!auth::userpwd::response(client_sock, ok))
		{
			return false;
		}

		return ok;
	}

	/* rewrite */
	static auto connect_dest(const std::string& host, const std::string& port) noexcept -> SOCKET
	{
		addrinfo hints{};
		hints.ai_family = AF_INET;
		hints.ai_socktype = SOCK_STREAM;

		addrinfo* results = nullptr;
		if(getaddrinfo(host.c_str(), port.c_str(), &hints, &results) != 0)
		{
			return INVALID_SOCKET;
		}

		SOCKET remote = INVALID_SOCKET;
		for(addrinfo* p = results; p; p = p->ai_next)
		{
			remote = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
			if(remote == INVALID_SOCKET)
			{
				continue;
			}

			if(connect(remote, p->ai_addr, static_cast<int>(p->ai_addrlen)) == 0)
			{
				break;
			}

			closesocket(remote);
			remote = INVALID_SOCKET;
		}

		freeaddrinfo(results);
		return remote;
	}

	void relay(SOCKET const client_sock, SOCKET const remote_sock)
	{
		char buffer[8192];
		SOCKET sockets[2] = {client_sock, remote_sock};

		while (true)
		{
			fd_set readSet;
			FD_ZERO(&readSet);
			FD_SET(client_sock, &readSet);
			FD_SET(remote_sock, &readSet);

			int ready = select(0, &readSet, nullptr, nullptr, nullptr);
			if(ready <= 0)
			{
				break;
			}

			for(SOCKET from : sockets)
			{
				if(!FD_ISSET(from, &readSet))
				{
					continue;
				}

				int n = recv(from, buffer, sizeof(buffer), 0);
				if(n <= 0)
				{
					return;
				}

				SOCKET to = (from == client_sock) ? remote_sock : client_sock;
				if(!send_full(to, buffer, n))
				{
					return;
				}
			}
		}
	}


	int constexpr address_type_not_supported = 0x08;
	int constexpr general_socks_faliure = 0x01;
	static auto ipv4(SOCKET const client_sock) noexcept -> std::string
	{
		unsigned char addr[4];
		if(!recv_full(client_sock, reinterpret_cast<char*>(addr), 4))
		{
			closesocket(client_sock);
			return{};
		}

		char text[INET_ADDRSTRLEN]{};
		if(!inet_ntop(AF_INET, addr, text, sizeof(text)))
		{
			reply(client_sock, general_socks_faliure);
			closesocket(client_sock);
			return{};
		}

		return std::string(text);

	}

	static auto domain(SOCKET const client_sock) noexcept -> std::string
	{
		unsigned char len = 0;
		if(!recv_full(client_sock, reinterpret_cast<char*>(&len), 1) || len == 0)
		{
			reply(client_sock, address_type_not_supported);
			closesocket(client_sock);
			return{};
		}

		std::string host;

		host.resize(len);
		if(!recv_full(client_sock, host.data(), len))
		{
			closesocket(client_sock);
			return{};
		}

		return host;
	}

	static auto ipv6(SOCKET const client_sock) noexcept -> std::string
	{
		unsigned char addr[16];
		if(!recv_full(client_sock, reinterpret_cast<char*>(addr), 16))
		{
			closesocket(client_sock);
			return{};
		}

		char text[INET6_ADDRSTRLEN]{};
		if(!inet_ntop(AF_INET6, addr, text, sizeof(text)))
		{

			reply(client_sock, general_socks_faliure);
			closesocket(client_sock);
			return{};
		}

		return std::string(text);
	}

	int constexpr opt_ipv4 = 0x01;
	int constexpr opt_domain = 0x03;
	int constexpr opt_ipv6 = 0x04;


	using f_addr_dispatch = std::function<std::string(SOCKET const)>;
	std::unordered_map<unsigned char, f_addr_dispatch> um_addrtype_table =
	{
		{opt_ipv4, ipv4},
		{opt_domain, domain},
		{opt_ipv6, ipv6},
	};



	static void handle(SOCKET const client_sock) noexcept
	{
		if(!authenticate(client_sock))
		{
			closesocket(client_sock);
			return;
		}

		int constexpr not_supported = 0x04;
		int constexpr request_len = 4;
		unsigned char request[request_len];
		if(!recv_full(client_sock, reinterpret_cast<char*>(request), request_len))
		{
			reply(client_sock, not_supported); 
			closesocket(client_sock);
			return;
		}

		int constexpr version_index = 0;
		int constexpr version = 0x05;

		int constexpr cmd_index = 1;
		int constexpr cmd_connect = 0x01;

		int constexpr reserved_index = 2;
		int constexpr reserved = 0x00;

		if(request[version_index] != version || request[cmd_index] != cmd_connect || request[reserved_index] != reserved)
		{
			reply(client_sock, not_supported);
			closesocket(client_sock);
			return;
		}



		int const addr_type = request[3];

		auto it = um_addrtype_table.find(addr_type);
		if(it == um_addrtype_table.end())
		{
			reply(client_sock, address_type_not_supported);
			closesocket(client_sock);
			return;
		}

		std::string const host = it->second(client_sock);
		if(host.empty())
		{
			return;
		}


		unsigned char port_bytes[2];
		if(!recv_full(client_sock, reinterpret_cast<char*>(port_bytes), 2))
		{
			closesocket(client_sock);
			return;
		}
		unsigned short port = (port_bytes[0] << 8) | port_bytes[1];
		std::string port_text = std::to_string(port);


		int constexpr connection_refused = 0x05;
		int constexpr success = 0x00;
		SOCKET remote_sock = connect_dest(host, port_text);
		if(remote_sock == INVALID_SOCKET)
		{
			reply(client_sock, connection_refused);
			closesocket(client_sock);
			return;
		}

		reply(client_sock, success);
		relay(client_sock, remote_sock);

		closesocket(remote_sock);
		closesocket(client_sock);
	}

}

#endif
