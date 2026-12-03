// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: Apache-2.0

//! Any bytes as an HTTP/1.1 request on one stream into the Streamable HTTP
//! handler, with bearer auth on: no input may panic.

#![no_main]

use std::io::{self, Cursor, Read, Write};

use libfuzzer_sys::fuzz_target;
use passmcp_sdk::{http::HttpServerHandler, server::McpServer};

struct Duplex<'a> {
    input: Cursor<&'a [u8]>,
    output: Vec<u8>,
}

impl Read for Duplex<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.input.read(buf)
    }
}

impl Write for Duplex<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.output.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fuzz_target!(|data: &[u8]| {
    let srv = McpServer::new("fuzz", "0.0.0");
    let mut handler = HttpServerHandler::new(&srv).with_bearer_auth(
        |tok| tok == "fuzz-token",
        "https://fuzz.example/.well-known/oauth-protected-resource",
    );
    let mut stream = Duplex {
        input: Cursor::new(data),
        output: Vec::new(),
    };
    let _ = handler.serve_http1_stream(&mut stream);
});
