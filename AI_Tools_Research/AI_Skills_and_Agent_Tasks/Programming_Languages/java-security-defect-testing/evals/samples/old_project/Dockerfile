# EXPECT is written above the line it belongs to in this file
# EXPECT-NEXT JAVA-OLD-05 JAVA-BLD-11
FROM openjdk:12
# EXPECT-NEXT JAVA-BLD-02
RUN curl -o /plant/agent.jar https://files.plant.example/agent.jar
COPY app.jar /plant/app.jar
# EXPECT-NEXT JAVA-JVM-05
CMD java -jar /plant/app.jar
