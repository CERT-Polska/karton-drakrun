# karton-drakrun

[DRAKVUF Sandbox](https://github.com/CERT-Polska/drakvuf-sandbox) integration with [Karton](https://github.com/CERT-Polska/karton).

Its job is to collect a task from [MWDB](https://github.com/CERT-Polska/mwdb-core) with a sample to analyze, push it to a DRAKVUF Sandbox instance and get the analysis results back to MWDB (including memdumps and pcap file).

**Consumes:**
```json
{
    "type": "sample",
    "stage": "recognized",
    "platform": "win32" || "win64",
    "execute": true
},
{
    "type": "sample",
    "stage": "recognized",
    "kind": "archive",
    "executable_package": true
}
```

**Produces:**
```json
{
    "type": "sample",
    "stage": "analyzed"
},
{
    "type": "analysis",
    "kind": "drakrun"
},
{
    "type": "analysis-debug",
    "kind": "drakrun"
}
```

Result payload for `type="sample", stage="analyzed"` follows the scheme below:

```json
{
    "sample": ...,
    "attributes": {
        "drakrun": [{
            "karton_id": "<root uid>",
            "drakrun_id": "<DRAKVUF Sandbox analysis id>",
        }],
    },
},
```

Emitted `type="analysis"` contains payload scheme expected by [karton-config-extractor](https://github.com/CERT-Polska/karton-config-extractor)

```json
{
    "sample": Resource,
    "dumps.zip": Resource, // Resource with zipped dumps from JoeSandbox
    "dumps_metadata": [
        {"filename": <dump1_filename>, "base_address": <dump1_base_address>},
        {"filename": <dump2_filename>, "base_address": <dump2_base_address>},
        {"filename": <dump3_filename>, "base_address": <dump3_base_address>},
        ...
    ],
    "dump.pcap": Resource, // pcap with captured traffic
    "tlsmon.log": Resource, // captured TLS master keys
}
```

## Usage

Make sure you have set up the core Karton system: https://github.com/CERT-Polska/karton

Modify your `karton.ini` configuration to point at your Karton instance and set the
`drakrun` section (see [Configuration](#configuration)), then:

```shell
$ pip install karton-drakrun

$ karton-drakrun
```

## Configuration

The service reads its own `[drakrun]` section from `karton.ini`:

```diff
 ...

+ [drakrun]
+ url = http://drakvuf-sandbox.example:5000
```

- `url` (or env `KARTON_DRAKRUN_URL`) is the address of your
  [DRAKVUF Sandbox](https://github.com/CERT-Polska/drakvuf-sandbox) API instance.
  There is no default — the service refuses to start without it. The URL must start
  with `http://` or `https://` (a trailing slash is stripped automatically).

Any of these values can also be provided through environment variables, using
karton's standard `KARTON_<SECTION>_<KEY>` scheme (e.g. `KARTON_DRAKRUN_URL`).

Karton connection details (Gateway URL, S3, authorization tokens) go to `karton.ini`,
see the [service configuration docs](https://karton-core.readthedocs.io/en/latest/service_configuration.html).

**Authorization (Karton 6.1+):** if your Karton instance enforces service authorization,
generate the claims specification for this service and issue a token:

```shell
$ karton-auth claims karton.drakrun | karton-auth issue
```

See [getting started](https://karton-core.readthedocs.io/en/latest/getting_started.html#service-configuration)
for the full flow (keypair generation, JWKS for the Gateway, token placement in `karton.ini`).

**Network:** apart from the Karton backend itself, the only outgoing connection this
service makes is to your DRAKVUF Sandbox API
([documentation](https://drakvuf-sandbox.readthedocs.io/en/latest/)).

<img width="1920" height="428" alt="image" src="https://github.com/user-attachments/assets/d5d3d1c3-c579-43a8-9404-5f3794f41b6a" />
