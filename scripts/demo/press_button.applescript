-- Press a button of the SpecGraph window by an ASCII alias of its Chinese label.
-- usage: osascript press_button.applescript monitor|overview|drill|locate|graph
-- Prints "ok <x> <y>" or "missing". (The alias is ASCII on purpose: osascript decodes
-- non-ASCII arguments with the caller's locale, which the recording process does not set.)

on run argv
	set wantedAlias to item 1 of argv
	if wantedAlias is "monitor" then
		set wanted to "实时监控"
	else if wantedAlias is "overview" then
		set wanted to "保护总览"
	else if wantedAlias is "drill" then
		set wanted to "安全演练"
	else if wantedAlias is "locate" then
		set wanted to "定位这一步"
	else if wantedAlias is "graph" then
		set wanted to "看执行图"
	else if wantedAlias is "graph_tab" then
		set wanted to "执行图"
	else
		return "unknown"
	end if
	tell application "SpecGraph-Monitor" to activate
	delay 0.8
	tell application "System Events"
		tell process "sgdemo"
			set frontmost to true
			delay 0.4
			set nodes to entire contents of window 1
			repeat with node in nodes
				try
					if (role of node) is "AXButton" then
						if (name of node) is wanted then
							set {x, y} to position of node
							set {w, h} to size of node
							set cx to (x + w div 2) as integer
							set cy to (y + h div 2) as integer
							click at {cx, cy}
							return "ok " & cx & " " & cy
						end if
					end if
				end try
			end repeat
		end tell
	end tell
	return "missing"
end run
