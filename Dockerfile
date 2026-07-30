# VULN (Security Misconfiguration): single-stage build style shown here for
# benchmark simplicity; runs as root; base tag not pinned to digest.
FROM mcr.microsoft.com/dotnet/sdk:7.0

WORKDIR /app
COPY . .
RUN dotnet restore
RUN dotnet publish -c Release -o out

ENV ASPNETCORE_URLS=http://+:8082
EXPOSE 8082

CMD ["dotnet", "out/InsuranceVuln.dll"]
