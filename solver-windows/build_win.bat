@echo off
rem Builds Espresso Systems' CUDA solver (search.cu, from github.com/EspressoSystems/PQSB) on Windows.
rem Copy this file and win_compat.h into pqai-btc-everything/implementation-app/solver/ of your PQSB clone, then run it.
rem Needs Visual Studio 2019 Build Tools and CUDA (nvcc). Change -arch to your GPU (sm_89 = RTX 40xx, sm_86 = RTX 30xx).
call "C:\Program Files (x86)\Microsoft Visual Studio\2019\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul 2>nul
cd /d "%~dp0"
nvcc -O3 -arch=sm_89 -include win_compat.h -o search.exe search.cu
