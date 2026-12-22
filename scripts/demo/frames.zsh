#!/bin/zsh
# Pull review frames out of a recorded .mov (one every few seconds plus the last second).
# usage: frames.zsh <video.mov> <output-dir>

set -u
if (( $# != 2 )); then
  print -u2 -- "usage: ${0:t} <video.mov> <output-dir>"
  exit 2
fi
mkdir -p "$2"
rm -f "$2"/frame_*.png
swift - "$1" "$2" <<'SWIFT' 2>/dev/null
import AppKit
import AVFoundation

let args = CommandLine.arguments
let asset = AVURLAsset(url: URL(fileURLWithPath: args[1]))
let semaphore = DispatchSemaphore(value: 0)
var duration = 0.0
Task {
    duration = (try? await asset.load(.duration)).map(CMTimeGetSeconds) ?? 0
    semaphore.signal()
}
semaphore.wait()
print(String(format: "duration: %.1fs", duration))

let generator = AVAssetImageGenerator(asset: asset)
generator.appliesPreferredTrackTransform = true
generator.requestedTimeToleranceBefore = .zero
generator.requestedTimeToleranceAfter = CMTime(seconds: 0.5, preferredTimescale: 600)
var times: [Double] = []
var cursor = 1.5
while cursor < duration {
    times.append(cursor)
    cursor += 4
}
times.append(max(0, duration - 1))
for (index, seconds) in times.enumerated() {
    let time = CMTime(seconds: min(seconds, max(0, duration - 0.2)), preferredTimescale: 600)
    guard let image = try? generator.copyCGImage(at: time, actualTime: nil) else { continue }
    let bitmap = NSBitmapImageRep(cgImage: image)
    // Half resolution is enough to judge the layout and keeps the files small.
    let scaled = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: image.width / 2, pixelsHigh: image.height / 2,
        bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
        colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: scaled)
    NSImage(cgImage: image, size: NSSize(width: image.width / 2, height: image.height / 2)).draw(
        in: NSRect(x: 0, y: 0, width: image.width / 2, height: image.height / 2))
    NSGraphicsContext.restoreGraphicsState()
    if let data = scaled.representation(using: .png, properties: [:]) {
        let name = String(format: "%@/frame_%02d_%05.1fs.png", args[2], index, seconds)
        try? data.write(to: URL(fileURLWithPath: name))
    }
}
SWIFT
ls "$2" | wc -l | tr -d ' '
print "frames in $2"
