import asyncio
import json
import pathlib
import tempfile
from pathlib import Path
from time import time
from typing import Any, cast

import aiohttp
from aiohttp_retry import ExponentialRetry, RetryClient
from karton.core.asyncio import Karton, RemoteResource, Resource, Task
from karton.core.task import TaskPriority

ANALYSIS_WAIT_LIMIT = 60 * 30
ANALYSIS_POLL_INTERVAL = 10


def http_url(value: str) -> str:
    """Ensure that provided value looks like a HTTP URL (https://sth),
    and strip a trailing slash. The goal is to avoid confusion between
    "url.com", "http://url.com", "http://url.com/", etc.
    """
    if not value.startswith("http"):
        raise ValueError("URL should start with http[s]://")
    return value.rstrip("/")


class KartonDrakrun(Karton):
    """
    Sends sample to DRAKVUF Sandbox for analysis and retrieves the results:
    - memdumps (dumps.zip, dumps_metadata)
    - pcap (dump.pcap)
    - analysis id ("drakrun" attribute)
    """

    identity = "karton.drakrun"
    filters = [
        {
            "type": "sample",
            "stage": "recognized",
            "platform": "win32",
            "execute": "!False",
        },
        {
            "type": "sample",
            "stage": "recognized",
            "platform": "win64",
            "execute": "!False",
        },
        {
            "type": "sample",
            "stage": "recognized",
            "kind": "archive",
            "executable_package": "True",
        },
    ]
    egress_filters = [
        {"type": "sample", "stage": "analyzed"},
        {"type": "analysis", "kind": "drakrun"},
        {"type": "analysis-debug", "kind": "drakrun"},
    ]

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)

        if not self.config.get("drakrun", "url"):
            raise RuntimeError(
                "Drakrun config section is missing the drakrun url parameter"
            )
        self.drakrun_url = http_url(self.config.get("drakrun", "url"))

    async def _get_large_file(
        self, session: RetryClient, url: str, out_file: str
    ) -> Resource | None:
        path = Path(out_file)
        try:
            async with session.get(url) as r:
                r.raise_for_status()
                with path.open("wb") as f:
                    async for chunk in r.content.iter_chunked(8 * 4096):
                        f.write(chunk)
        except aiohttp.ClientResponseError as e:
            if e.status == 404:
                self.log.warning(f"Analysis artifact doesn't exist ({e}).")
                return None
            else:
                self.log.error(f"HTTP error occurred while downloading the file: {e}")
                raise

        self.log.info(f"Download complete: {out_file}")
        return Resource(name=path.name, path=path.as_posix())

    async def _upload_sample_to_drakrun(
        self,
        session: RetryClient,
        sample_resource: RemoteResource,
        target_filename: str,
        analysis_timeout: int,
        plugins: list[str],
        archive_entry_path: str | None = None,
        archive_password: str | None = None,
        preset: str | None = None,
        start_command: str | None = None,
    ) -> str:
        # Download the resource to a temporary file
        async with sample_resource.download_temporary_file() as tmp_sample_file:
            with open(tmp_sample_file.name, "rb") as sample_file:
                # Build form data
                form_fields = {
                    "file_name": target_filename,
                    "timeout": str(analysis_timeout),
                    "plugins": json.dumps(plugins),
                }

                if archive_entry_path is not None:
                    form_fields["archive_entry_path"] = archive_entry_path
                    form_fields["extract_archive"] = "true"

                if archive_password is not None:
                    form_fields["archive_password"] = archive_password

                request_data = aiohttp.FormData(form_fields)
                request_data.add_field("file", sample_file, filename=target_filename)
                if preset is not None:
                    request_data.add_field("preset", preset)
                if start_command is not None:
                    request_data.add_field("start_command", start_command)
                # Send file to drakvuf
                async with session.post("/api/upload", data=request_data) as response:
                    if response.status != 200:
                        self.log.error(f"""
                            Failed to upload sample to DRAKVUF Sandbox, response code:
                            {response.status}
                            """)
                        response.raise_for_status()
                    uid = (await response.json())["task_uid"]
        self.log.info(
            "Sample uploaded to DRAKVUF Sandbox, analysis id: %s, timeout: %d seconds",
            uid,
            analysis_timeout,
        )
        return uid

    async def _wait_for_analysis_start(self, session: RetryClient, uid: str):
        try:
            async with session.get("/api/status/" + uid) as response:
                data = await response.json()
            if data["status"] != "queued":
                return
            self.log.info(f"Waiting for {uid} analysis to start.")
            while data["status"] == "queued":
                await asyncio.sleep(ANALYSIS_POLL_INTERVAL)
                async with session.get("/api/status/" + uid) as response:
                    data = await response.json()
        except aiohttp.ClientError as e:
            self.log.warning(f"Retrying status check after error: {e}")

    async def _wait_for_analysis(
        self, session: RetryClient, uid: str
    ) -> dict[str, Any] | None:

        await self._wait_for_analysis_start(session, uid)
        analysis_start = time()
        self.log.info(
            f"Waiting for {uid} analysis results for {ANALYSIS_WAIT_LIMIT} seconds..."
        )
        while (elapsed := time() - analysis_start) < ANALYSIS_WAIT_LIMIT:
            if self.debug:
                print(
                    f"({self.current_task.task_uid}) Polling for {uid} results "
                    f"(elapsed {int(elapsed)} / {ANALYSIS_WAIT_LIMIT} seconds)..."
                )
            try:
                async with session.get("/api/status/" + uid) as response:
                    data = await response.json()
                if data["status"] in ["failed", "finished", "unknown"]:
                    break
            except aiohttp.ClientError as e:
                self.log.warning(f"Retrying status check after error: {e}")
            await asyncio.sleep(ANALYSIS_POLL_INTERVAL)
        else:
            raise RuntimeError(
                f"Analysis {uid} has not finished after {ANALYSIS_WAIT_LIMIT} seconds."
            )
        if data["status"] != "finished":
            return None

        return data

    async def _send_final_task(
        self,
        sample_resource: RemoteResource,
        dumps_metadata: list[dict[str, str]],
        analysis_files: dict[str, Resource],
    ) -> None:
        # Send results for further processing
        headers = {"type": "analysis", "kind": "drakrun"}
        if self.debug:
            headers = {"type": "analysis-debug", "kind": "drakrun"}
        task = Task(
            headers=headers,
            payload={
                "sample": sample_resource,
                "dumps_metadata": dumps_metadata,
                **analysis_files,
            },
        )
        self.log.info("Sending analysis for further processing.")
        await self.send_task(task)

    async def _fetch_and_process_results(
        self,
        session: RetryClient,
        metadata: dict[str, Any],
        sample_resource: RemoteResource,
        uid: str,
    ) -> None:
        self.log.info(f"Analysis {uid} finished. Fetching the results.")
        with tempfile.TemporaryDirectory() as tmp_analysis_dir:
            dumps_rsrc = await self._get_large_file(
                session=session,
                url="/api/dumps/" + uid,
                out_file=f"{tmp_analysis_dir}/dumps.zip",
            )
            if not dumps_rsrc:
                self.log.error("No dumps. Analysis probably failed.")
                return
            pcap_rsrc = await self._get_large_file(
                session=session,
                url="/api/pcap_file/" + uid,
                out_file=f"{tmp_analysis_dir}/dump.pcap",
            )
            if not pcap_rsrc:
                self.log.error("No pcap. Analysis probably failed.")
                return
            analysis_files = {
                "dumps.zip": dumps_rsrc,
                "dump.pcap": pcap_rsrc,
            }
            tlsmon_log_rsrc = await self._get_large_file(
                session=session,
                url="/api/logs/" + uid + "/tlsmon",
                out_file=f"{tmp_analysis_dir}/tlsmon.log",
            )
            if tlsmon_log_rsrc:
                analysis_files["tlsmon.log"] = tlsmon_log_rsrc
            dumps_metadata = metadata["dumps_metadata"]
            await self._send_final_task(sample_resource, dumps_metadata, analysis_files)

    async def _send_analysis_update_task(
        self, sample_resource: RemoteResource, uid: str
    ):
        task = Task(
            headers={"type": "sample", "stage": "analyzed"},
            payload={
                "sample": sample_resource,
                "attributes": {
                    "drakrun": [
                        {"drakrun_id": uid, "karton_id": self.current_task.root_uid}
                    ],
                },
            },
        )
        await self.send_task(task)

    def _get_sample_name(self, task: Task, sample_resource: RemoteResource) -> str:
        if task.payload.get("target_filename"):
            return task.payload["target_filename"]
        if task.payload.get("archive_filename"):
            return task.payload["archive_filename"]

        sample_filename = pathlib.PurePath(sample_resource.name)
        sample_extension = sample_filename.suffix.removeprefix(".").lower()
        header_extension = task.headers.get("extension", "")

        if header_extension and sample_extension != header_extension:
            self.log.info(
                f"Sample extension mismatch. Found '{sample_extension}', "
                f"fixing to '{header_extension}'"
            )
            sample_filename = sample_filename.with_suffix("." + header_extension)

        return sample_filename.name

    async def process(self, task: Task) -> None:
        # Get the incoming sample
        sample_resource = cast(RemoteResource, task.get_resource("sample"))
        analysis_timeout = task.payload.get(
            "timeout", 5 * 60 if task.priority == TaskPriority.LOW else 10 * 60
        )
        plugins = task.payload.get(
            "plugins",
            ["apimon", "filetracer", "memdump", "procmon", "socketmon", "tlsmon"],
        )
        preset = task.payload.get("preset")
        start_command = task.payload.get("start_command")
        archive_entry_path = task.get_payload("archive_entry_path", default=None)
        archive_password = task.get_payload("archive_password", default=None)

        target_filename = self._get_sample_name(task, sample_resource)
        self.log.info(f"Received {target_filename} for analysis.")

        if archive_entry_path is not None:
            self.log.info(f"Archive with entry path: {archive_entry_path}")

        retry_options = ExponentialRetry(
            attempts=5,
            start_timeout=1,
            factor=2.0,
            statuses={500, 502, 503, 504},
            exceptions={aiohttp.ClientConnectionError},
        )
        async with RetryClient(
            base_url=self.drakrun_url, retry_options=retry_options
        ) as session:
            uid = await self._upload_sample_to_drakrun(
                session,
                sample_resource,
                target_filename,
                analysis_timeout,
                plugins,
                preset=preset,
                start_command=start_command,
                archive_entry_path=archive_entry_path,
                archive_password=archive_password,
            )

            await self._send_analysis_update_task(sample_resource, uid)

            metadata = await self._wait_for_analysis(session, uid)
            if not metadata:
                self.log.error("Analysis failed, skipping result fetch")
                return

            await self._fetch_and_process_results(
                session, metadata, sample_resource, uid
            )


if __name__ == "__main__":
    # Here comes the main
    KartonDrakrun.main()
