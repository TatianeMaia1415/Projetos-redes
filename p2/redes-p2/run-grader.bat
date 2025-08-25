@echo off
set GRADER_REPO=https://github.com/thotypous/redes-p2-grader
if exist grader (
    cd grader && git pull && cd ..
) else (
    git clone %GRADER_REPO% grader
)
grader\run