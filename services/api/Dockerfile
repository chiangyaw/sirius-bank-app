# ---- build stage: compile the WAR (no local Java/Maven needed) ----
FROM maven:3.8.6-openjdk-11 AS build
WORKDIR /src
COPY pom.xml .
# Warm the dependency cache first for faster rebuilds.
RUN mvn -q -B dependency:go-offline
COPY src ./src
RUN mvn -q -B clean package
# -> /src/target/ROOT.war

# ---- runtime stage: standalone Tomcat 9 on JDK 11 ----
# Pinned to a Tomcat 9 build PRIOR to the 9.0.62 Spring4Shell mitigation and a
# Spring version < 5.3.18, so CVE-2022-22965 is exploitable. DEMO ONLY.
FROM tomcat:9.0.60-jdk11-openjdk-slim

# Tools the post-exploitation steps rely on (credential access, DB looting, exfil).
RUN apt-get update && \
    apt-get install -y --no-install-recommends sudo gosu postgresql-client curl ca-certificates findutils iproute2 procps && \
    rm -rf /var/lib/apt/lists/*

# Run Tomcat as an unprivileged user so escalation to root is observable.
RUN useradd -r -m -d /home/tomcat -s /bin/bash tomcat && \
    chown -R tomcat:tomcat "$CATALINA_HOME"

# Deploy our app as the ROOT context; drop Tomcat's bundled default webapps.
RUN rm -rf "$CATALINA_HOME"/webapps/*
COPY --from=build /src/target/ROOT.war "$CATALINA_HOME"/webapps/ROOT.war
RUN chown tomcat:tomcat "$CATALINA_HOME"/webapps/ROOT.war

COPY entrypoint.sh plant-footholds.sh /usr/local/bin/
RUN chmod +x /usr/local/bin/entrypoint.sh /usr/local/bin/plant-footholds.sh

EXPOSE 8080
# Entrypoint runs as root to plant the scenario (random creds, flags, ONE
# randomized priv-esc path) from env, then drops to 'tomcat' via gosu.
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
