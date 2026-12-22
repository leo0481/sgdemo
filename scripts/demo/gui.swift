//! Small GUI helpers for the demo recording (compiled with `swiftc`, macOS only).
//!
//! `gui move <x> <y>`   move the pointer without clicking
//! `gui click <x> <y>`  move the pointer, then left-click once
//!
//! Run it from a process that already holds Accessibility (for example a script started by
//! Ghostty); it never asks for permissions itself.

import CoreGraphics
import Foundation

let args = CommandLine.arguments
guard args.count >= 3, let x = Double(args[1]), let y = Double(args[2]) else {
    FileHandle.standardError.write(Data("usage: gui <move|click> <x> <y>\n".utf8))
    exit(2)
}
let point = CGPoint(x: x, y: y)
let source = CGEventSource(stateID: .hidSystemState)

func post(_ type: CGEventType, clickCount: Int64 = 0) {
    guard let event = CGEvent(mouseEventSource: source, mouseType: type, mouseCursorPosition: point, mouseButton: .left) else {
        return
    }
    event.setIntegerValueField(.mouseEventClickState, value: clickCount)
    event.post(tap: .cghidEventTap)
}

post(.mouseMoved)
if args[0] == "click" {
    usleep(140_000)
    post(.leftMouseDown, clickCount: 1)
    usleep(70_000)
    post(.leftMouseUp, clickCount: 1)
}
