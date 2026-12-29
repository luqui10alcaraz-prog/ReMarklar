<p align="center"><img src="docs/images/tenlives.png" alt="Mac OS X Cheetah on an iMac, a MacBook Pro and a MacBook Air" width="900"></p>

# ReMarklar

ReMarklar is a fork of [TenLives](https://github.com/Jab-Bonstein/TenLives) aimed at running Mac OS X 10.0.3 Cheetah on a wider range of x86 PCs. It adds a Legacy BIOS path for older PCs while retaining the upstream Intel Mac and EFI workflow.

The Acer TravelMate 250 has booted its installed Cheetah system using the experimental ICH4-M USB boot profile. SeaBIOS tests cover IDE and HFS+ discovery and destination selection in Apple's installer. A complete graphical installation with automatic BIOS bootloader setup and broader hardware support remain in development.

The [PC guide](cheetah/bios/README.md) describes the layout, setup and validation. The original TenLives instructions and credits follow below.

## Original TenLives documentation

# AI Disclaimer:
I just wanted to be fully transparent that the majority of this project was coded by Claude. I directed it and tested it on my Macs myself. 

**Run Mac OS X 10.0 "Cheetah" natively on an Intel Mac.**

Mac OS X 10.0 came out in 2001 and only ever ran on PowerPC Macs. TenLives takes your own install disc, translates everything on it to Intel, and writes a startup
drive. There is no emulator: the Mac starts Cheetah by itself, and you install it with Apple's own installer.

> You need your own Mac OS X 10.0.3 installer image. **Only 10.0.3 is supported**, so 10.0.0 and 10.0.4 disc images will not work. TenLives contains no part of Mac OS X. Everything of Apple's is read from your disc, on your Mac.

## What you need

- **To Run The App:** a Mac with macOS 11 Big Sur or later, Apple Silicon or Intel, and an Internet Connection.
- **Your Disc Image:** Mac OS X 10.0.3, as an `.iso` or `.dmg`
- **An External Drive:** 4 GB for the installer only drive, or 32 GB or more for an installer + a blank partition to install Mac OS X on. **The whole drive is erased.**
- **To run it:** A supported target Mac (see below)

## Supported Macs

| Mac | Result |
|---|---|
| MacBook Pro 13", 2011 | ✅ Works, completely tested |
| MacBook Air 13", 2015 | ✅ Works, completely tested |
| MacBook Air 11", 2014 | ✅ Works, not completely tested but basically the same hardware as the 2015 |
| Mac Mini 2011 | ✅ Boots perfectly, not completely tested but basically the same hardware as the 2011 |
| iMac 27", 2010 | 🟡 Boots perfectly, not completely tested |
| Mac Mini 2009 | 🟡 Boots perfectly, not completely tested |
| iMac 21.5" 4K, 2017 | 🔴 Does NOT BOOT YET, this issue will be resolved early January |
| All 32-Bit Intel Macs | 🔴 Does NOT BOOT YET |
| Macs from 2008-2012 | 🟡 Most probably will boot, can't guarantee all features |
| Macs from 2013-2015 | 🟡 Most probably will boot, can't guarantee all features |
| Macs from 2016-2020 (Non T2) | 🔴 Some may boot, but most won't. A way to get around this issue is to try to use a USB 2.0 hub but this isn't proven |
| All T2 Macs | 🔴 Not supported by TenLives |

**It would be very helpful if you told us your issues so I can improve this tool**
[tell us how it went](../../issues/new/choose).

## A note on Third Party App Capability

The TenLives app has a feature where you can upload many different archive formats with original PowerPC apps for 10.0 inside, TenLives will tell you if they are compatible with 10.0. They get bundled into the installer and translated to Intel during the drive creation. Most of them should work, but I haven't accounted for every app, so it may not work. A confirmed app that works perfectly is iTunes 1.1.2 for Mac OS X.

## How to use it

1. Open TenLives and choose the image of your disc.
2. Add PowerPC apps of your own, if you like. They are translated too.
3. Choose a USB drive and press **Create**. TenLives builds the installer and writes the drive.
4. Plug the drive into the Intel Mac, hold **Option** while it starts, and choose **Install Mac OS X**.
5. Install it with Apple's Installer, on the same drive or on a disk inside the Mac. Disk Utility is in the Installer menu, if the disk has to be erased first.

TenLives isn't signed, so macOS asks before opening it the first time: open **System Settings > Privacy & Security** and click
**Open Anyway**.

## What works

| | |
|---|---|
| ✅ | Starting from USB and from internal disks |
| ✅ | Built-in screen, keyboard and trackpad, with two-finger scrolling (Multitouch) |
| ✅ | Sound from the built-in speakers |
| ✅ | Wi-Fi, with the original AirPort menu |
| ✅ | Ethernet |
| ✅ | Battery level, brightness and volume keys |
| ✅ | The apps on the disc, such as Finder, TextEdit, QuickTime Player, Sherlock and System Preferences |
| ✅ | Today's websites in Internet Explorer 5, through a helper called WebBridge |
| 🟡 | Third Party PowerPC app translated to Intel. Most that are translated work but not all of them |
| 🟡 | Sleep: the screen goes dark, but the Mac doesn't sleep deeply |
| ❌ | Graphics acceleration, Bluetooth, more than one processor core |

Note: iTunes isn't included, because it isn't on the 10.0.3 disc. 

## Something doesn't work?

In the app, choose **Help > Report an Issue**, or [open an issue here](../../issues/new/choose).

## More

- [How it works](docs/how-it-works.md)
- [Building it from source](docs/building.md)
- [Licences](NOTICE.md): our own code is MIT. The kernel changes are under Apple's open-source licence, and the Linux Wi-Fi drivers under the GPL.

Made by [Jab-Bonstein](https://github.com/Jab-Bonstein) with [Claude](https://claude.com/claude-code).

Mac, Mac OS X, MacBook and iMac are trademarks of Apple Inc. TenLives is not connected with Apple.
