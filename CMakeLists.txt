
find_package(Crow CONFIG REQUIRED)

add_executable(CMakeProject1
    "CMakeProject1.cpp"
    "CMakeProject1.h"
    "DetectionEngine.cpp"
    "DetectionEngine.h"
)

target_link_libraries(CMakeProject1 PRIVATE Crow::Crow)

set_property(TARGET CMakeProject1 PROPERTY CXX_STANDARD 17)
set_property(TARGET CMakeProject1 PROPERTY CXX_STANDARD_REQUIRED ON)
file(COPY ${CMAKE_CURRENT_SOURCE_DIR}/static
     DESTINATION ${CMAKE_CURRENT_BINARY_DIR})
