@echo off
REM Demo for the video: each step waits for a key press.
cd /d "%~dp0"
python smartfix.py accounts/demo.json
pause
cls
python smartfix.py accounts/demo.json --from intern --compare
pause
cls
echo Drawing the attack maps: before the fix (left) and after (right)...
python smartfix.py accounts/demo.json --map maps/demo >nul
python maps_side_by_side.py maps/demo >nul
start "" "maps\demo_both.png"
echo Close the picture (Alt+F4), then press a key for the fix plan.
pause
cls
python smartfix.py accounts/demo.json --plan
