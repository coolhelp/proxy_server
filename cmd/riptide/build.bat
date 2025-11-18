@echo off
REM Set environment variables for cross-compilation
set GOARCH=amd64
set GOOS=linux

REM Create build directory if it doesn't exist
if not exist build (
    mkdir build
)

REM Build for Linux platform and output to build directory
echo Building for Linux platform...
go build -o build/riptide 2>&1 || (
    echo Build failed.
    pause
    exit /b 1
)

REM Reset environment variables (optional)
set GOARCH=
set GOOS=

echo Build completed successfully.
pause
