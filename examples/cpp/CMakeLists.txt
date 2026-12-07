cmake_minimum_required(VERSION 3.16)
project(warden_example CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_executable(warden_example main.cpp)

# warden.hpp needs nothing on Windows except system libraries (Visual Studio links them itself).
if(WIN32)
  target_link_libraries(warden_example PRIVATE winhttp bcrypt)
else()
  find_package(CURL REQUIRED)
  target_link_libraries(warden_example PRIVATE CURL::libcurl)
endif()
