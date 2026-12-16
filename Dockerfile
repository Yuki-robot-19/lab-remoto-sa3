# ---------- Estagio 1: compila (gera stubs gRPC a partir do .proto e empacota um fat jar) ----------
FROM maven:3.9-eclipse-temurin-17 AS build
WORKDIR /src
COPY pom.xml .
COPY src ./src
RUN mvn -B -q -DskipTests package

# ---------- Estagio 2: imagem final, enxuta e sem privilegios de root ----------
FROM eclipse-temurin:17-jre
RUN useradd --system --uid 10001 labuser \
 && mkdir -p /data /certs \
 && chown labuser /data
WORKDIR /app
COPY --from=build /src/target/labremoto-sa3.jar /app/app.jar
USER labuser
CMD ["java", "-cp", "/app/app.jar", "br.senai.fatesg.labremoto.ServerMain"]
