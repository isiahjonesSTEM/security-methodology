rem EXPECT-NEXT CS-WIN-01 CS-WIN-02
sc create Poll binPath= "C:\Program Files\Plant\poll.exe" obj= LocalSystem
rem EXPECT-NEXT CS-WIN-03
icacls "C:\Program Files\Plant" /grant Everyone:F
rem EXPECT-NEXT CS-RUN-03
set ASPNETCORE_ENVIRONMENT=Development
rem EXPECT-NEXT CS-BLD-04
dotnet publish -c Debug
