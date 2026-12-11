#
#  ida/proxy.py
#  Tweak Studio
#
#  Created by Tanner Bennett on 2021-05-24
#  Originated from file created by Ethan Arbuckle on 2021-03-05
#  Copyright (c) 2021 Ethan Arbuckle and Tanner Bennett. All rights reserved.
#
#  References used:
#  Demangle inhibitor flags: https://github.com/rcx/ida-scripts/blob/master/cfg/ida.cfg
#

import contextlib
import http.client
import http.server as https
import json
import os
import threading
import traceback

import idc
from ida_auto import auto_wait
from ida_loader import load_plugin

from endpoints import kEndpoints
from globals import wantsShutdown

load_plugin('hexx64')
load_plugin('hexarm64')
auto_wait()

class RequestHandler(https.BaseHTTPRequestHandler):
    def do_POST(self):
        content_length = int(self.headers.get("Content-Length", 0))
        posted_data = json.loads(self.rfile.read(content_length)) if content_length > 0 else {}

        for handler in kEndpoints:
            if self.path == handler.PATH:
                try:
                    self.respond(200, handler.run(**posted_data))
                except Exception as e:
                    self.respond(500, None, str(e) + '\n' + traceback.format_exc())

                if wantsShutdown():
                    # shutdown() waits for serve_forever() to return, which this thread is running
                    threading.Thread(target=self.server.shutdown).start()

                break
        else:
            self.respond(404, None, "Unknown endpoint: " + self.path)

    def respond(self, status, data, error=None):
        response = {"data": data}
        if error:
            response["error"] = error

        # Serialize first, so that a response that isn't JSON-serializable, like bytes, is an error
        body = json.dumps(response).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-type", "application/json")
        self.end_headers()
        self.wfile.write(body)



if __name__ == "__main__":

    # Create server with first available port
    server = https.HTTPServer(("127.0.0.1", 0), RequestHandler)

    # Notify extension of our port
    myPort = server.server_address[1]
    callback = http.client.HTTPConnection('127.0.0.1', int(os.environ["EXT_PORT"]))
    headers = {'Content-type': 'application/json'}
    body = json.dumps({'port': myPort})
    callback.request('POST', '/tweakstudio/ida', body, headers)

    # Begin serving requests
    with contextlib.suppress(KeyboardInterrupt):
        server.serve_forever()

    server.server_close()
    idc.qexit(0)
