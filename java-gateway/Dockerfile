FROM eclipse-temurin:17-jdk-alpine AS build
WORKDIR /build
COPY java-gateway/src/main/java ./src
RUN mkdir -p out && javac -d out $(find src -name "*.java")

FROM eclipse-temurin:17-jre-alpine
WORKDIR /app
COPY --from=build /build/out ./out
EXPOSE 8080
CMD ["java", "-cp", "out", "com.incidentcopilot.gateway.GatewayServer"]
