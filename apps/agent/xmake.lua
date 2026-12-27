target("crossdesk-agent")
    add_rules("crossdesk.headless")
    set_kind("binary")
    set_languages("c++17")
    add_deps("crossdesk_agent_runtime", "crossdesk_wire", "minirtc")
    add_packages("openssl3", "nlohmann_json", "spdlog")
    add_includedirs("../../deps/submodules/minirtc/src/api", "../../libs/controller/include")
    add_files("main.cpp", "../../libs/controller/src/controller_diagnostics.cpp")
    if is_plat("macosx") then
        add_ldflags("-Wl,-dead_strip,-dead_strip_dylibs", {force = true})
    elseif is_plat("windows") then
        set_runtimes("MT")
        add_syslinks("ws2_32", "iphlpapi")
    elseif is_plat("linux") then
        add_syslinks("pthread", "rt")
    end
target_end()

-- Exercise both production endpoints against an in-process MiniRTC transport.
-- Keep real signaling and LAN discovery out of this test binary.
target("crossdesk_startup_test")
    add_rules("crossdesk.headless")
    set_kind("binary")
    set_default(false)
    add_deps("crossdesk_agent_runtime", "crossdesk_wire", "crossdesk_file_browser")
    add_packages("openssl3", "nlohmann_json")
    add_includedirs("../../deps/submodules/minirtc/src/api", "../../libs/controller/include",
                    "../desktop/src/network/lan")
    add_files("main.cpp", {defines = {"main=RunAgent"}})
    add_files("tests/startup_test.cpp", "../../libs/controller/src/controller_*.cpp",
              "../../libs/controller/src/encoded_video.cpp", "../../libs/controller/src/latest_frame.cpp")
    remove_files("../../libs/controller/src/controller_diagnostics.cpp")
    if is_plat("windows") then
        add_defines("NOMINMAX", "WIN32_LEAN_AND_MEAN")
    end
target_end()
