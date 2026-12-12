@echo off
setlocal
set "ROOT_DIR=%~dp0"
if "%PYTHONPATH%"=="" (
  set "PYTHONPATH=%ROOT_DIR%src"
) else (
  set "PYTHONPATH=%ROOT_DIR%src;%PYTHONPATH%"
)
python -m brainwatch_cli %*
exit /b %ERRORLEVEL%
