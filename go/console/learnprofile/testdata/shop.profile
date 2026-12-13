# possessio learned profile for subject shop on host web01
# built by the console from 8 observations; learning since 2026-10-01.
# Apply on the server with possessio-tracer enforce; it checks this file's sha256.
#include <tunables/global>

profile possessio.shop /usr/lib/jvm/java-8-openjdk-amd64/jre/bin/java {
  #include <abstractions/base>
  #include <abstractions/nameservice>
  capability net_bind_service,
  network inet stream,
  /opt/shop/conf/app.properties r,
  /var/log/jetty/*.request.log wa,
  /usr/bin/convert rix,
  audit deny /bin/sh x,
  audit deny /bin/bash x,
  audit deny /bin/dash x,
  audit deny /usr/bin/sh x,
  audit deny /usr/bin/bash x,
  audit deny /usr/bin/dash x,
  audit deny /bin/busybox x,
  audit deny /usr/bin/python* x,
  audit deny /usr/bin/perl x,
  audit deny /usr/bin/php* x,
  audit deny /usr/bin/ruby* x,
  audit deny /usr/bin/curl x,
  audit deny /usr/bin/wget x,
  audit deny /bin/nc* x,
  audit deny /usr/bin/nc* x,
  audit deny /usr/bin/ncat x,
  audit deny /usr/bin/socat x,
  audit deny /usr/bin/telnet x,
}
