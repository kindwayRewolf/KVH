cmake_minimum_required(VERSION 3.10)
project(GitDiffViewer C)

set(CMAKE_C_STANDARD 11)

add_executable(GitDiffViewer WIN32 main.c)
target_link_libraries(GitDiffViewer comctl32 shell32)

# Enable Unicode
target_compile_definitions(GitDiffViewer PRIVATE UNICODE _UNICODE)
