set_project("crossdesk")
set_xmakever("3.1.1")
set_license("GPL-3.0-only")

local source_dir = os.getenv("CROSSDESK_SOURCE_DIR") or os.scriptdir()
local desktop_platform = is_plat("windows", "macosx", "linux") or
    (not is_plat("iphoneos", "android", "harmony") and is_host("windows", "macosx", "linux"))

add_rules("mode.release", "mode.debug")
set_languages("c++17")
set_encodings("utf-8")
if is_plat("windows") then
    -- Shared wire targets and third-party packages must use the same CRT as
    -- the native applications; a setting inside apps/cli does not reach them.
    set_runtimes("MT")
end
add_requires("nlohmann_json 3.11.3")

option("CROSSDESK_BUILD_DESKTOP")
    set_default(desktop_platform)
    set_showmenu(true)
    set_description("Build the desktop client")
option_end()

option("CROSSDESK_BUILD_CLI")
    set_default(false)
    set_showmenu(true)
    set_description("Build the terminal controller")
option_end()

option("CROSSDESK_BUILD_AGENT")
    set_default(false)
    set_showmenu(true)
    set_description("Build the headless diagnostic peer")
option_end()

local build_desktop = desktop_platform and not is_config("CROSSDESK_BUILD_DESKTOP", false)
local build_cli = has_config("CROSSDESK_BUILD_CLI")
local build_agent = has_config("CROSSDESK_BUILD_AGENT")
if build_agent and not desktop_platform then
    raise("CrossDesk agent supports Windows, macOS and Linux")
end
if build_cli and not desktop_platform then
    raise("CrossDesk CLI supports Windows, macOS and Linux")
end

if desktop_platform then
    includes(path.join(source_dir, "apps/desktop/xmake/options.lua"))
    setup_options_and_dependencies(build_desktop)
end

if build_desktop then
    includes(path.join(source_dir, "apps/desktop/xmake/platform.lua"))
    includes(path.join(source_dir, "apps/desktop/xmake/rules/slint.lua"))
    includes(path.join(source_dir, "apps/desktop/xmake/rules/about_resources.lua"))
    includes(path.join(source_dir, "apps/desktop/xmake/rules/build_identity.lua"))
    includes(path.join(source_dir, "apps/desktop/xmake/targets.lua"))

    setup_platform_settings()
end

local wire_dir = path.join(source_dir, "libs/wire")

target("crossdesk_wire")
    set_kind("static")
    add_packages("nlohmann_json", {public = true})
    add_files(path.join(wire_dir, "src/*.cpp"))
    add_headerfiles(path.join(wire_dir,
        "include/(*.h)"))
    add_includedirs(path.join(wire_dir, "include"), {public = true})
target_end()

-- iOS packages this controller helper alongside the wire and MiniRTC archives.
-- Keep crypto headers out of the Objective-C++ bridge's public include paths.
if is_plat("iphoneos") then
    includes(path.join(source_dir, "deps/submodules/minirtc/thirdparty/openssl"))
    add_requires("openssl3 3.3.2", {system = false, configs = {shared = false}})
    -- MiniRTC patches the TLS socket layout. Both static archives must use its recipe.
    includes(path.join(source_dir, "deps/submodules/minirtc/thirdparty/websocketpp"))
    includes(path.join(source_dir, "libs/controller/mobile_direct.lua"))
    add_requires("asio 1.32.0", "websocketpp 0.8.2", {system = false})
    target("crossdesk_mobile_trust")
        add_mobile_direct_connection(source_dir)
        set_kind("static")
        add_packages("nlohmann_json", "openssl3")
        add_includedirs(path.join(source_dir, "libs/controller/include"))
        add_files(path.join(source_dir, "libs/controller/src/mobile_device_trust.cpp"))
        add_files(path.join(source_dir, "libs/controller/src/mobile_game_layout.cpp"))
    target_end()
end

target("crossdesk_file_browser")
    set_kind("static")
    set_languages("c++20")
    add_deps("crossdesk_wire")
    add_includedirs(path.join(source_dir, "libs/controller/include"), {public = true})
    add_files(path.join(source_dir, "libs/controller/src/file_browser.cpp"))
target_end()

-- CLI source packages omit tests; full checkouts retain these existing targets.
if os.isdir(path.join(wire_dir, "tests")) then
    target("crossdesk_wire_test")
        set_kind("binary")
        set_default(false)
        add_deps("crossdesk_wire")
        add_files(path.join(wire_dir, "tests/wire_test.cpp"))
    target_end()

    target("crossdesk_agent_mux_test")
        set_kind("binary")
        set_default(false)
        add_deps("crossdesk_wire")
        add_files(path.join(wire_dir, "tests/agent_mux_test.cpp"))
    target_end()

    target("keyboard_state_wire_test")
        set_kind("binary")
        set_default(false)
        add_deps("crossdesk_wire")
        add_files(path.join(wire_dir,
            "tests/keyboard_state_wire_test.cpp"))
    target_end()
end

if build_desktop then
    includes(path.join(source_dir, "deps/submodules"),
        path.join(source_dir, "deps/thirdparty"))
    setup_targets()
end

-- Include MiniRTC only once, including combined CLI/agent builds.
if (build_cli or build_agent) and not build_desktop then
    add_requireconfs("**.openssl", "**.openssl3",
        {version = "3.3.2", system = false, override = true})
    includes(path.join(source_dir, "deps/thirdparty/openssl"))
    includes(path.join(source_dir, "deps/submodules/minirtc"))
end

local runtime_dir = path.join(source_dir, "libs/agent_runtime")
if build_desktop or build_agent or (build_cli and os.isdir(runtime_dir)) then
    if not build_desktop and not build_cli then
        add_requires("openssl3 3.3.2", {system = false})
    end
    -- MiniRTC already requires standalone Asio and its patched WebSocket++
    -- in every configuration above. Use those packages without re-registering.
    local function add_cdp_packages()
        add_packages("asio", "websocketpp")
        if is_plat("windows") then
            add_defines("NOMINMAX", "WIN32_LEAN_AND_MEAN")
        end
    end
    -- setup_platform_settings adds desktop links at project scope. Keep the
    -- agent's own link inputs identical in standalone and combined builds.
    rule("crossdesk.headless")
        on_load(function (target)
            target:set("links", nil)
            target:set("frameworks", nil)
            if target:is_plat("macosx") and target:name() == "crossdesk-agent" then
                -- The static MiniRTC archive includes native codec objects.
                target:add("frameworks", "VideoToolbox", "CoreMedia", "CoreVideo",
                           "Security", "Foundation", "SystemConfiguration",
                           "CoreFoundation", "CoreServices")
            end
        end)
        after_load(function (target)
            -- Static GIO advertises AppKit on every MiniRTC object dependency.
            -- Use the explicit framework list above for the headless targets.
            if target:is_plat("macosx") then
                for _, dep in ipairs(target:orderdeps()) do
                    target:extraconf_set("deps", dep:name(), "frameworks", false)
                end
            end
        end)
    rule_end()
    target("crossdesk_agent_runtime")
        add_rules("crossdesk.headless")
        set_kind("static")
        set_languages("c++17")
        add_deps("crossdesk_wire")
        add_packages("openssl3", "nlohmann_json")
        add_cdp_packages()
        if build_cli and not build_agent and not build_desktop then
            set_default(false)
        end
        add_includedirs(path.join(runtime_dir, "include"), {public = true})
        add_headerfiles(path.join(runtime_dir, "include/(*.h)"))
        add_files(path.join(runtime_dir, "src/*.cpp"))
        if is_plat("windows") then
            add_syslinks("ws2_32", "iphlpapi", {public = true})
        elseif is_plat("linux") then
            add_syslinks("pthread", "rt", {public = true})
        end
    target_end()
    target("crossdesk_agent_runtime_test")
        add_rules("crossdesk.headless")
        set_kind("binary")
        set_default(false)
        add_deps("crossdesk_agent_runtime", "crossdesk_wire")
        add_packages("nlohmann_json", "openssl3")
        add_cdp_packages()
        add_files(path.join(runtime_dir, "tests/agent_runtime_test.cpp"))
    target_end()
end

if build_agent then
    includes(path.join(source_dir, "apps/agent/xmake.lua"))
end

if build_cli then
    includes(path.join(source_dir, "apps/cli/xmake.lua"))
end
