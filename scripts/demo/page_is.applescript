-- Report whether the SpecGraph window shows a button that exists on one page only.
-- usage: osascript page_is.applescript monitor    -> "yes" when 实时监控 is the active page
-- The alias is ASCII because osascript decodes arguments with the caller's locale.

on run argv
	set wantedAlias to item 1 of argv
	if wantedAlias is "monitor" then
		set wanted to "逐步讲解"
	else
		return "unknown"
	end if
	tell application "System Events"
		tell process "sgdemo"
			set nodes to entire contents of window 1
			repeat with node in nodes
				try
					if (role of node) is "AXButton" and (name of node) is wanted then return "yes"
				end try
			end repeat
		end tell
	end tell
	return "no"
end run
