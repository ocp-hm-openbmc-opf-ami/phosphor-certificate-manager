project(
    'phosphor-certificate-manager',
    'cpp',
    default_options: [
        'buildtype=debugoptimized',
        'cpp_std=c++23',
        'warning_level=3',
        'werror=true',
    ],
    meson_version: '>=1.1.1',
)

if (get_option('tests').enabled())
# Apply local patches at configure time; --forward is a no-op if already applied
run_command(
    'patch', '-p1', '--forward',
    '-i', meson.source_root() / 'patches/0001-renew-rekey.patch',
    check: false,
)
endif

cpp = meson.get_compiler('cpp')

if (get_option('tests').enabled())
        sdbusplus_dep = subproject('sdbusplus').get_variable('sdbusplus_dep')
	phosphor_dbus_interfaces_dep = dependency('phosphor-dbus-interfaces-ami')
	phosphor_logging_dep = subproject('phosphor-logging').get_variable('phosphor_logging_dep')
else
        sdbusplus_dep = dependency('sdbusplus')
	phosphor_dbus_interfaces_dep = dependency('phosphor-dbus-interfaces')
	phosphor_logging_dep = dependency('phosphor-logging')
endif
sdeventplus_dep = dependency('sdeventplus')
cli11_dep = dependency('cli11', required: false)
has_cli11 = meson.get_compiler('cpp').has_header_symbol(
    'CLI/CLI.hpp',
    'CLI::App',
    dependencies: cli11_dep,
    required: false,
)
if not has_cli11
    cli11_proj = subproject('cli11', required: false)
    assert(cli11_proj.found(), 'CLI11 is required')
    cli11_dep = cli11_proj.get_variable('CLI11_dep')
endif

systemd_dep = dependency('systemd')
openssl_dep = dependency('openssl')

config_data = configuration_data()
config_data.set('authority_limit', get_option('authority-limit'))
config_data.set('authorities_list_name', get_option('authorities-list-name'))

if get_option('allow-expired').allowed()
    config_data.set('allow_expired', 'true')
else
    config_data.set('allow_expired', 'false')
endif

configure_file(
    input: 'config.h.in',
    output: 'config.h',
    configuration: config_data,
)

phosphor_certificate_deps = [
    openssl_dep,
    phosphor_dbus_interfaces_dep,
    phosphor_logging_dep,
    sdbusplus_dep,
    sdeventplus_dep,
    cli11_dep,
]

cert_manager_lib = static_library(
    'phosphor-certificate-manager',
    [
        'argument.cpp',
        'certificate.cpp',
        'certs_manager.cpp',
        'csr.cpp',
        'watch.cpp',
        'x509_utils.cpp',
    ],
    dependencies: phosphor_certificate_deps,
)

cert_manager_dep = declare_dependency(
    link_with: cert_manager_lib,
    dependencies: phosphor_certificate_deps,
)

executable(
    'phosphor-certificate-manager',
    'mainapp.cpp',
    dependencies: cert_manager_dep,
    install: true,
)

if get_option('ca-cert-extension').allowed()
    subdir('bmc-vmi-ca')
endif

subdir('dist')

if get_option('tests').allowed()
    subdir('test')
endif

