bin_name = horny.exe
strip =  -flto -ffunction-sections -fdata-sections -Wl,--gc-sections -Wl,--strip-all 
static = -static -static-libstdc++ # -static-libgcc 
winapi = -mwindows -lws2_32 

clean:
	rm -f $(bin_name)

install:
	x86_64-w64-mingw32-g++ main.cpp -o $(bin_name) $(strip) $(static) $(winapi)
