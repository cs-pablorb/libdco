project('libdco', 'c',
  version         : '0.1.0',
  license         : 'MPL-2.0',
  default_options : [
    'c_std=c11',
    'warning_level=2',
    'b_ndebug=if-release',
  ])

cc = meson.get_compiler('c')

libnl      = dependency('libnl-3.0',      required : true)
libnl_genl = dependency('libnl-genl-3.0', required : true)

# fcntl / socket / etc. are in libc; some distros need -lm for nothing, but
# we don't.  Only add what is actually needed.
deps = [libnl, libnl_genl]

inc = include_directories('include', 'src')

libdco = library('dco',
  sources             : ['src/dco.c'],
  include_directories : inc,
  dependencies        : deps,
  version             : meson.project_version(),
  soversion           : '0',
  install             : true)

install_headers('include/libdco.h')

pkg = import('pkgconfig')
pkg.generate(libdco,
  name        : 'libdco',
  filebase    : 'libdco',
  description : 'Userspace driver for the Linux ovpn kernel module',
  version     : meson.project_version())

# Optional: a minimal example / smoke-test binary (not installed)
if get_option('examples')
  executable('dco-version',
    sources             : ['examples/dco_version.c'],
    include_directories : inc,
    link_with           : libdco,
    dependencies        : deps)
endif
