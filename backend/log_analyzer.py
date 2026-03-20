#!/usr/bin/env python3
"""
Secure P2P Messenger Log Analyzer with Log Rotation Support

- Handles rotated log files (access.log, access.log.1, etc.)
- Tracks file positions by inode to survive rotations
- Supports compressed logs (.gz)
- Maintains restart-safe state via positions.json and ts.json
"""

import re
import json
import time
import uuid
import threading
import queue
import paramiko
import yaml
from pathlib import Path
import hashlib
import gzip
from datetime import datetime
import calendar

with open("config.yaml") as f:
    CONFIG = yaml.safe_load(f)

HANDSHAKE_DIR = Path(CONFIG["handshake_dir"])
SESSIONS_DIR = Path(CONFIG["sessions_dir"])
HANDSHAKE_DIR.mkdir(exist_ok=True)
SESSIONS_DIR.mkdir(exist_ok=True)

sessions = {}
sessions_lock = threading.Lock()
log_queue = queue.Queue()

# Patterns
HANDSHAKE_PATTERN = re.compile(
    r'GET /log\?hash=([^&\s]+)'
    r'&pubkey_enc=([^&\s]+)'
    r'&salt=([^&\s]+)'
    r'&timestamp=(\d+)'
    r'&pub_salt=([^&\s]+)'
)

RESPONSE_PATTERN = re.compile(
    r'GET /log\?hash=([^&\s]+)'
    r'&pubkey_enc=([^&\s]+)'
)

MSG_PATTERN = re.compile(
    r'GET /log\?session_id=([a-f0-9\-]+)&msg=([^&\s]+)(?:&from=(\d))?'
)

LOG_TIMESTAMP_PATTERN = re.compile(r'\[([^\]]+)\]')


def url_decode(s):
    import urllib.parse
    return urllib.parse.unquote(s)


def parse_apache_time(time_str):
    """Parse [01/Jan/2024:12:34:56 +0000] to Unix timestamp"""
    try:
        clean = time_str.strip('[]')
        if ' +' in clean or ' -' in clean:
            dt_str, tz = clean.rsplit(' ', 1)
            dt = datetime.strptime(dt_str, "%d/%b/%Y:%H:%M:%S")
            sign = 1 if tz[0] == '+' else -1
            tz_hours = int(tz[1:3])
            tz_minutes = int(tz[3:5]) if len(tz) > 3 else 0
            offset = sign * (tz_hours * 3600 + tz_minutes * 60)
            timestamp = calendar.timegm(dt.timetuple()) - offset
        else:
            dt = datetime.strptime(clean, "%d/%b/%Y:%H:%M:%S")
            timestamp = calendar.timegm(dt.timetuple())
        return timestamp
    except:
        return 0


class RemoteLogManager:
    def __init__(self, server_config):
        self.server = server_config
        self.remote_base_dir = "/var/log/securechat"
        self.remote_ts_path = f"{self.remote_base_dir}/ts.json"
        self.remote_positions_path = f"{self.remote_base_dir}/positions.json"
        self._ensure_remote_dir()

    def _get_ssh_client(self):
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        if 'key_file' in self.server:
            client.connect(
                hostname=self.server['host'],
                port=self.server.get('port', 22),
                username=self.server['username'],
                key_filename=self.server['key_file']
            )
        else:
            client.connect(
                hostname=self.server['host'],
                port=self.server.get('port', 22),
                username=self.server['username'],
                password=self.server['password']
            )
        return client

    def _ensure_remote_dir(self):
        try:
            client = self._get_ssh_client()
            sftp = client.open_sftp()
            try:
                sftp.stat(self.remote_base_dir)
            except FileNotFoundError:
                stdin, stdout, stderr = client.exec_command(
                    f"sudo mkdir -p {self.remote_base_dir} && sudo chmod 755 {self.remote_base_dir}")
                stdout.read()
            sftp.close()
            client.close()
        except Exception as e:
            print(f"[!] Failed to ensure remote dir: {e}")

    def read_last_timestamp(self):
        """Read last processed timestamp from remote ts.json"""
        try:
            client = self._get_ssh_client()
            sftp = client.open_sftp()
            try:
                with sftp.open(self.remote_ts_path, 'r') as f:
                    data = json.load(f)
                    return data.get("last_timestamp", "")
            except FileNotFoundError:
                return ""
            finally:
                sftp.close()
                client.close()
        except Exception as e:
            print(f"[!] Failed to read ts.json: {e}")
            return ""

    def write_last_timestamp(self, timestamp_str):
        """Write timestamp to remote ts.json"""
        try:
            client = self._get_ssh_client()
            sftp = client.open_sftp()
            temp_path = self.remote_ts_path + ".tmp"
            with sftp.open(temp_path, 'w') as f:
                json.dump({"last_timestamp": timestamp_str}, f)
            stdin, stdout, stderr = client.exec_command(f"mv {temp_path} {self.remote_ts_path}")
            stdout.read()
            sftp.close()
            client.close()
        except Exception as e:
            print(f"[!] Failed to write ts.json: {e}")

    def read_positions(self):
        """Read file positions from remote positions.json"""
        try:
            client = self._get_ssh_client()
            sftp = client.open_sftp()
            try:
                with sftp.open(self.remote_positions_path, 'r') as f:
                    return json.load(f)
            except FileNotFoundError:
                return {}
            finally:
                sftp.close()
                client.close()
        except Exception as e:
            print(f"[!] Failed to read positions.json: {e}")
            return {}

    def write_positions(self, positions):
        """Write file positions to remote positions.json"""
        try:
            client = self._get_ssh_client()
            sftp = client.open_sftp()
            temp_path = self.remote_positions_path + ".tmp"
            with sftp.open(temp_path, 'w') as f:
                json.dump(positions, f)
            stdin, stdout, stderr = client.exec_command(f"mv {temp_path} {self.remote_positions_path}")
            stdout.read()
            sftp.close()
            client.close()
        except Exception as e:
            print(f"[!] Failed to write positions.json: {e}")

    def get_log_files(self):
        """Get all log files matching the pattern (including rotated)"""
        try:
            client = self._get_ssh_client()
            # List all files matching log pattern
            log_path = self.server['log_path']
            log_dir = str(Path(log_path).parent)
            log_basename = Path(log_path).name

            # Get all files that match log_basename* (including .1, .2.gz, etc.)
            stdin, stdout, stderr = client.exec_command(f"find {log_dir} -name '{log_basename}*' -type f | sort -r")
            files = stdout.read().decode().strip().split('\n')
            client.close()

            # Filter and sort properly
            valid_files = []
            for f in files:
                if f.strip():
                    valid_files.append(f.strip())

            # Sort by modification time (newest first) but ensure .gz files are handled
            # For now, return as-is (find with -type f should give us all)
            return valid_files
        except Exception as e:
            print(f"[!] Failed to get log files: {e}")
            return [self.server['log_path']]

    def get_file_inode(self, filepath):
        """Get inode and device ID for a file"""
        try:
            client = self._get_ssh_client()
            stdin, stdout, stderr = client.exec_command(f"stat -c '%i %d' {filepath} 2>/dev/null")
            result = stdout.read().decode().strip()
            client.close()
            if result:
                inode, dev = result.split()
                return f"{dev}:{inode}"
            return None
        except Exception as e:
            print(f"[!] Failed to get inode for {filepath}: {e}")
            return None

    def read_file_chunk(self, filepath, offset, size=65536):
        """Read a chunk from a file (handles .gz files)"""
        try:
            client = self._get_ssh_client()
            sftp = client.open_sftp()

            if filepath.endswith('.gz'):
                # Read entire compressed file (small rotated logs)
                with sftp.open(filepath, 'rb') as f:
                    compressed_data = f.read()
                # Decompress in memory
                decompressed = gzip.decompress(compressed_data)
                content = decompressed.decode('utf-8', 'ignore')
                sftp.close()
                client.close()
                return content, len(compressed_data)
            else:
                # Read from offset
                with sftp.open(filepath, 'r') as f:
                    f.seek(offset)
                    content = f.read(size)
                sftp.close()
                client.close()
                return content, len(content)
        except Exception as e:
            print(f"[!] Failed to read file {filepath}: {e}")
            return "", 0


def update_session_timestamp(session_id):
    with sessions_lock:
        if session_id not in sessions:
            sessions[session_id] = {'last_update': time.time()}
        else:
            sessions[session_id]['last_update'] = time.time()


def process_logs_and_update_ts(remote_log_manager):
    """Process logs and update ts.json after each successful update"""
    while True:
        try:
            line = log_queue.get(timeout=1)

            # Extract timestamp for ts.json
            ts_match = LOG_TIMESTAMP_PATTERN.search(line)
            current_ts_str = ts_match.group(0) if ts_match else ""

            # Handshake
            m1 = HANDSHAKE_PATTERN.search(line)
            if m1:
                hash_val = m1.group(1)
                path = HANDSHAKE_DIR / f"{hash_val}.json"
                if not path.exists():
                    data = {
                        "initiator_pubkey": m1.group(2),
                        "pub_salt": m1.group(5),
                        "timestamp": int(m1.group(4)),
                        "session_id": str(uuid.uuid4())
                    }
                    with open(path, 'w') as f:
                        json.dump(data, f)
                    if current_ts_str:
                        remote_log_manager.write_last_timestamp(current_ts_str)
                log_queue.task_done()
                continue

            # Response
            m2 = RESPONSE_PATTERN.search(line)
            if m2:
                hash_val = m2.group(1)
                handshake_path = HANDSHAKE_DIR / f"{hash_val}.json"
                if handshake_path.exists():
                    with open(handshake_path) as f:
                        handshake = json.load(f)
                    now = int(time.time())
                    if now - handshake["timestamp"] <= 600:
                        sid = handshake["session_id"]
                        update_session_timestamp(sid)
                        for i, pubkey in enumerate([handshake["initiator_pubkey"], m2.group(2)], 1):
                            with open(SESSIONS_DIR / f"session_{sid}_{i}.json", 'w') as f:
                                json.dump({"publicKey": pubkey, "lastMessages": []}, f)
                        if current_ts_str:
                            remote_log_manager.write_last_timestamp(current_ts_str)
                    handshake_path.unlink()
                log_queue.task_done()
                continue

            # Message
            m3 = MSG_PATTERN.search(line)
            if m3:
                session_id = m3.group(1)
                msg = url_decode(m3.group(2))
                from_user = m3.group(3)

                update_session_timestamp(session_id)
                updated = False

                # Route message to correct recipient file
                if from_user == "1":
                    target_files = ["2"]
                elif from_user == "2":
                    target_files = ["1"]
                else:
                    target_files = ["1", "2"]

                for file_suffix in target_files:
                    path = SESSIONS_DIR / f"session_{session_id}_{file_suffix}.json"
                    if path.exists():
                        try:
                            with open(path, 'r') as f:
                                data = json.load(f)
                            if msg not in data["lastMessages"]:
                                data["lastMessages"].append(msg)
                                if len(data["lastMessages"]) > 3:
                                    data["lastMessages"].pop(0)
                                with open(path, 'w') as f:
                                    json.dump(data, f)
                                updated = True
                        except Exception as e:
                            print(f"[!] Error updating {path}: {e}")

                if updated and current_ts_str:
                    remote_log_manager.write_last_timestamp(current_ts_str)
                log_queue.task_done()
                continue

            log_queue.task_done()
        except queue.Empty:
            continue
        except Exception as e:
            print(f"[!] Processing error: {e}")


def cleanup_expired_sessions():
    EXPIRY_SECONDS = 3 * 3600
    while True:
        try:
            now = time.time()
            expired_sessions = []
            with sessions_lock:
                for sid, info in list(sessions.items()):
                    if now - info['last_update'] > EXPIRY_SECONDS:
                        expired_sessions.append(sid)
                for sid in expired_sessions:
                    del sessions[sid]
            for sid in expired_sessions:
                for i in (1, 2):
                    path = SESSIONS_DIR / f"session_{sid}_{i}.json"
                    if path.exists():
                        path.unlink()
                        print(f"[+] Deleted expired session: {sid}")
            time.sleep(600)
        except Exception as e:
            print(f"[!] Cleanup error: {e}")
            time.sleep(600)


def tail_log_files_with_rotation(server_config):
    """Tail all log files with rotation support"""
    log_manager = RemoteLogManager(server_config)

    # Read last positions
    positions = log_manager.read_positions()
    last_timestamp_str = log_manager.read_last_timestamp()
    last_timestamp = parse_apache_time(last_timestamp_str) if last_timestamp_str else 0

    # Get all log files
    log_files = log_manager.get_log_files()
    print(f"[+] Found log files: {log_files}")

    # Initialize file states
    file_states = {}
    for filepath in log_files:
        inode = log_manager.get_file_inode(filepath)
        if inode:
            if inode in positions:
                # Resume from saved position
                file_states[filepath] = {
                    'inode': inode,
                    'offset': positions[inode].get('offset', 0),
                    'last_processed': positions[inode].get('last_processed', 0)
                }
            else:
                # New file - start from beginning if it might contain relevant data
                file_time = 0
                try:
                    client = log_manager._get_ssh_client()
                    stdin, stdout, stderr = client.exec_command(f"stat -c %Y {filepath}")
                    file_time = int(stdout.read().decode().strip())
                    client.close()
                except:
                    pass

                # If file is newer than last_timestamp, start from beginning
                start_offset = 0 if file_time >= last_timestamp else None
                if start_offset is not None:
                    file_states[filepath] = {
                        'inode': inode,
                        'offset': start_offset,
                        'last_processed': 0
                    }

    while True:
        try:
            # Refresh log files (in case of new rotations)
            current_log_files = log_manager.get_log_files()

            # Process each file
            for filepath in current_log_files:
                if filepath not in file_states:
                    # New file detected
                    inode = log_manager.get_file_inode(filepath)
                    if inode:
                        file_states[filepath] = {
                            'inode': inode,
                            'offset': 0,
                            'last_processed': 0
                        }

                if filepath in file_states:
                    state = file_states[filepath]
                    offset = state['offset']

                    # Read chunk
                    content, bytes_read = log_manager.read_file_chunk(filepath, offset)
                    if content:
                        # Process lines
                        lines = content.split('\n')
                        for line in lines[:-1]:  # Skip last incomplete line
                            if line.strip():
                                # Check timestamp
                                ts_match = LOG_TIMESTAMP_PATTERN.search(line)
                                if ts_match:
                                    log_ts = parse_apache_time(f"[{ts_match.group(1)}]")
                                    if log_ts > last_timestamp:
                                        log_queue.put(line)
                                        last_timestamp = log_ts
                                        log_manager.write_last_timestamp(f"[{ts_match.group(1)}]")

                        # Update offset
                        new_offset = offset + len('\n'.join(lines[:-1]) + '\n') if lines[:-1] else offset + len(content)
                        state['offset'] = new_offset

                        # Update positions
                        positions[state['inode']] = {
                            'offset': new_offset,
                            'last_processed': last_timestamp
                        }
                        log_manager.write_positions(positions)

                    # Handle case where file was truncated (rotation)
                    current_inode = log_manager.get_file_inode(filepath)
                    if current_inode != state['inode']:
                        # File was rotated - update inode
                        state['inode'] = current_inode
                        state['offset'] = 0
                        if current_inode:
                            positions[current_inode] = {
                                'offset': 0,
                                'last_processed': last_timestamp
                            }
                            log_manager.write_positions(positions)

            time.sleep(1)

        except Exception as e:
            print(f"[!] Log tailing error: {e}")
            time.sleep(5)


def main():
    threading.Thread(target=cleanup_expired_sessions, daemon=True).start()

    # Start processing thread (use first server's manager for ts updates)
    first_server = CONFIG['servers'][0] if CONFIG['servers'] else None
    if first_server:
        first_manager = RemoteLogManager(first_server)
        threading.Thread(
            target=process_logs_and_update_ts,
            args=(first_manager,),
            daemon=True
        ).start()

    # Start log tailers with rotation support
    for server in CONFIG['servers']:
        threading.Thread(
            target=tail_log_files_with_rotation,
            args=(server,),
            daemon=True
        ).start()
        time.sleep(0.5)

    print("[+] Log analyzer running (with log rotation support)...")
    try:
        while True:
            time.sleep(10)
    except KeyboardInterrupt:
        print("\n[+] Shutting down...")


if __name__ == '__main__':
    main()