//
//  iDownloadCMDs.swift
//  idownloadd
//
//  Created by Lars Fröder on 08.06.23.
//

import Foundation
import iDownload

let iDownloadCmds = [
    "help": iDownload_help,
    "cat": iDownload_cat,
    "cp": iDownload_cp,
    "ls": iDownload_ls,
] as [String: iDownloadCmd]

func iDownload_help(_ hndlr: iDownloadHandler, _ cmd: String, _ args: [String]) throws {
    try hndlr.sendline("Commands: help, ls <dir>, cat <file>, cp <src> <dst>")
}

func iDownload_ls(_ hndlr: iDownloadHandler, _ cmd: String, _ args: [String]) throws {
    let path = args.count >= 1 ? args[0] : "."
    do {
        let items = try FileManager.default.contentsOfDirectory(atPath: path)
        for item in items.sorted() {
            var isDir: ObjCBool = false
            let full = (path as NSString).appendingPathComponent(item)
            FileManager.default.fileExists(atPath: full, isDirectory: &isDir)
            try hndlr.sendline(isDir.boolValue ? "\(item)/" : item)
        }
        if items.isEmpty {
            try hndlr.sendline("(empty)")
        }
    } catch {
        try hndlr.sendline("Error: \(error.localizedDescription)")
    }
}

func iDownload_cat(_ hndlr: iDownloadHandler, _ cmd: String, _ args: [String]) throws {
    guard args.count >= 1 else {
        try hndlr.sendline("Usage: cat <filepath>")
        return
    }
    let path = args[0]
    if let data = FileManager.default.contents(atPath: path),
       let str = String(data: data, encoding: .utf8) {
        try hndlr.sendline(str)
    } else {
        try hndlr.sendline("Error: cannot read \(path)")
    }
}

func iDownload_cp(_ hndlr: iDownloadHandler, _ cmd: String, _ args: [String]) throws {
    guard args.count >= 2 else {
        try hndlr.sendline("Usage: cp <src> <dst>")
        return
    }
    do {
        if FileManager.default.fileExists(atPath: args[1]) {
            try FileManager.default.removeItem(atPath: args[1])
        }
        try FileManager.default.copyItem(atPath: args[0], toPath: args[1])
        try hndlr.sendline("OK")
    } catch {
        try hndlr.sendline("Error: \(error.localizedDescription)")
    }
}
