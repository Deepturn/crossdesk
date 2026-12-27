target("crossdesk-agent")
    add_rules("crossdesk.headless")
    set_kind("binary")
    set_languages("c++17")
    add_deps("crossdesk_agent_runtime", "crossdesk_wire", "minirtc")
    add_packages("openssl3", "nlohmann_json")
    add_includedirs("../../deps/submodules/minirtc/src/api")
    add_files("main.cpp")
    if is_plat("macosx") then
        add_ldflags("-Wl,-dead_strip,-dead_strip_dylibs", {force = true})
    elseif is_plat("windows") then
        set_runtimes("MT")
        add_syslinks("ws2_32", "iphlpapi")
    elseif is_plat("linux") then
        add_syslinks("pthread", "rt")
    end
target_end()
