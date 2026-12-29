#!/bin/sh
JAVA_HOME=/usr/lib/jvm/jdk1.6.0_45                                        # EXPECT JAVA-OLD-05
OPTS="$OPTS -agentlib:jdwp=transport=dt_socket,server=y,address=*:5005"   # EXPECT JAVA-JVM-01
OPTS="$OPTS -Dcom.sun.management.jmxremote.port=9010 -Dcom.sun.management.jmxremote.authenticate=false"      # EXPECT JAVA-JVM-02
OPTS="$OPTS -Xverify:none"                                                # EXPECT JAVA-JVM-03
OPTS="$OPTS -Djavax.net.ssl.trustStorePassword=Pl4nt"                     # EXPECT JAVA-JVM-04
OPTS="$OPTS -Djava.security.manager"                                      # EXPECT JAVA-JVM-07
OPTS="$OPTS --enable-native-access=ALL-UNNAMED"                           # EXPECT JAVA-NAT-05
OPTS="$OPTS -Dignition.allowunsignedmodules=true"                         # EXPECT JAVA-SCD-03
OPTS="$OPTS -Dcom.sun.jndi.rmi.object.trustURLCodebase=true"              # EXPECT JAVA-RMI-04
exec "$JAVA_HOME/bin/java" $OPTS -Dosgi.console=5555 -cp app.jar plant.Main      # EXPECT JAVA-EMB-02
