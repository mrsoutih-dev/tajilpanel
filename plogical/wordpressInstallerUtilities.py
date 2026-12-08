import json
import os
import re
import secrets
import shlex
import shutil
from datetime import datetime


WORDPRESS_VERSION = re.compile(r'^\d+\.\d+(?:\.\d+)?$')


def create_wordpress_status_file(directory='/home/cyberpanel'):
    """Reserve a private status file with an unguessable numeric filename.

    CyberPanel's legacy status endpoint accepts numeric filenames in this
    directory, so keep that format while removing the old four-digit collision
    risk. O_EXCL also prevents following or replacing a pre-created path.
    """
    if not os.path.isdir(directory):
        raise OSError('The CyberPanel status directory is unavailable.')

    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    flags |= getattr(os, 'O_NOFOLLOW', 0)
    for _ in range(10):
        status_path = os.path.join(directory, str(secrets.randbits(256)))
        try:
            descriptor = os.open(status_path, flags, 0o600)
        except FileExistsError:
            continue
        with os.fdopen(descriptor, 'w', encoding='utf-8') as status_file:
            json.dump({
                'state': 'running',
                'progress': 0,
                'message': 'Preparing WordPress installation.',
                'error': '',
                'site_url': '',
                'admin_url': '',
            }, status_file)
        return status_path

    raise OSError('Could not reserve a unique WordPress status file.')


def write_wordpress_status(status_path, state, progress, message,
                           error='', site_url='', admin_url=''):
    """Atomically replace a WordPress install status document."""
    if state not in ('running', 'success', 'failed'):
        raise ValueError('Invalid WordPress installation state.')
    status = {
        'state': state,
        'progress': max(0, min(100, int(progress))),
        'message': str(message or '')[:300],
        'error': str(error or '')[:700],
        'site_url': str(site_url or '')[:500],
        'admin_url': str(admin_url or '')[:500],
    }
    directory = os.path.dirname(os.path.abspath(status_path))
    temporary_path = os.path.join(
        directory,
        '.%s.%s.tmp' % (os.path.basename(status_path), secrets.token_hex(8)),
    )
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    flags |= getattr(os, 'O_NOFOLLOW', 0)
    descriptor = os.open(temporary_path, flags, 0o600)
    try:
        with os.fdopen(descriptor, 'w', encoding='utf-8') as status_file:
            json.dump(status, status_file)
        os.replace(temporary_path, status_path)
        os.chmod(status_path, 0o600)
    finally:
        try:
            os.unlink(temporary_path)
        except FileNotFoundError:
            pass


def parse_wordpress_status(status_text):
    """Parse the JSON status format while leaving legacy text statuses alone."""
    try:
        status = json.loads(status_text)
    except (TypeError, ValueError):
        return None
    if not isinstance(status, dict) or status.get('state') not in (
            'running', 'success', 'failed'):
        return None
    try:
        progress = int(status.get('progress', 0))
    except (TypeError, ValueError, OverflowError):
        progress = 0
    return {
        'state': status['state'],
        'progress': max(0, min(100, progress)),
        'message': str(status.get('message') or 'WordPress installation is running.')[:300],
        'error': str(status.get('error') or '')[:700],
        'site_url': str(status.get('site_url') or '')[:500],
        'admin_url': str(status.get('admin_url') or '')[:500],
    }


def redact_wordpress_error(message, *secrets_to_redact):
    """Keep install diagnostics useful without echoing submitted credentials."""
    safe_message = str(message or '')
    for secret in secrets_to_redact:
        if secret is not None and str(secret):
            safe_message = safe_message.replace(str(secret), '[redacted]')
    return safe_message[:1000]


def select_wordpress_version(offers):
    """Return the first valid release advertised by the WordPress API."""
    for offer in offers or ():
        if not isinstance(offer, dict):
            continue
        version = str(offer.get('current', '')).strip()
        if WORDPRESS_VERSION.fullmatch(version):
            return version
    raise ValueError('The WordPress API did not return a valid release.')


def wordpress_php_change_required(current_binary, required_binary):
    """Avoid restarting the web server when WordPress already uses the target PHP."""
    current = os.path.normpath(str(current_binary or ''))
    required = os.path.normpath(str(required_binary or ''))
    return not current or current != required


def build_wordpress_install_path(document_root, relative_path=''):
    """Resolve an install path and reject traversal or symlink escapes."""
    if not isinstance(document_root, str) or not os.path.isabs(document_root):
        raise ValueError('The website document root is invalid.')
    relative_path = str(relative_path or '').strip()
    if (relative_path.startswith('/') or relative_path.endswith('/')
            or '\x00' in relative_path or '\\' in relative_path):
        raise ValueError('The WordPress path contains unsupported characters.')
    components = relative_path.split('/') if relative_path else []
    if any(
        not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}', part)
        or '..' in part or part.endswith('.')
        for part in components
    ):
        raise ValueError('The WordPress path must stay inside the document root.')

    root = os.path.realpath(document_root)
    target = root
    for component in components:
        target = os.path.join(target, component)
        if os.path.islink(target):
            raise ValueError('The WordPress path cannot contain symbolic links.')
    target = os.path.realpath(target)
    try:
        if os.path.commonpath([root, target]) != root:
            raise ValueError('The WordPress path must stay inside the document root.')
    except ValueError:
        raise ValueError('The WordPress path must stay inside the document root.')
    return target.rstrip('/') + '/'


def _is_apache_backend_rewrite_file(path):
    """Recognize only the proxy rules generated for Apache Backend sites."""
    if os.path.islink(path) or not os.path.isfile(path):
        return False
    try:
        if os.path.getsize(path) > 8192:
            return False
        with open(path, 'r', encoding='utf-8', errors='strict') as rewrite_file:
            lines = [
                re.sub(r'\s+', ' ', line.strip())
                for line in rewrite_file
                if line.strip() and not line.lstrip().startswith('#')
            ]
    except (OSError, UnicodeError):
        return False

    allowed_rules = (
        re.compile(r'^rewriteengine on$', re.IGNORECASE),
        re.compile(r'^rewritecond %\{https\} (?:off|on|!=on)$', re.IGNORECASE),
        re.compile(
            r'^rewriterule \^\(\.\*\)\$ http://apachebackend/\$1 \[p(?:,l)?\]$',
            re.IGNORECASE,
        ),
        re.compile(
            r'^rewriterule \^\(\.\*\)\$ https?://proxyapachebackendssl/\$1 '
            r'\[p(?:,l)?\]$',
            re.IGNORECASE,
        ),
    )
    return bool(lines) and any(
        rule.fullmatch(line) for line in lines for rule in allowed_rules
    ) and all(
        any(rule.fullmatch(line) for rule in allowed_rules) for line in lines
    )


def wordpress_directory_allows_install(path, apache_backend=False):
    """Allow a new install beside known panel placeholders and Apache rules."""
    if os.path.islink(path) or not os.path.isdir(path):
        return False
    try:
        entries = os.listdir(path)
    except OSError:
        return False

    for entry in entries:
        entry_path = os.path.join(path, entry)
        if entry == 'index.html':
            if os.path.islink(entry_path) or not os.path.isfile(entry_path):
                return False
        elif entry == '.well-known':
            if os.path.islink(entry_path) or not os.path.isdir(entry_path):
                return False
        elif entry == '.htaccess' and apache_backend:
            if not _is_apache_backend_rewrite_file(entry_path):
                return False
        else:
            return False
    return True


def cleanup_wordpress_install_path(document_root, install_path,
                                  preexisting_entries, created_directories):
    """Remove only top-level entries absent from the pre-install snapshot."""
    root = os.path.realpath(document_root)
    target_argument = os.path.abspath(install_path.rstrip('/') or '/')
    if os.path.islink(target_argument):
        return
    target = os.path.realpath(target_argument)
    try:
        inside_root = os.path.commonpath([root, target]) == root
    except ValueError:
        inside_root = False
    if not inside_root:
        return

    if os.path.isdir(target):
        for entry in os.listdir(target):
            if entry in preexisting_entries:
                continue
            created_path = os.path.join(target, entry)
            if os.path.islink(created_path):
                os.unlink(created_path)
            elif os.path.isdir(created_path):
                shutil.rmtree(created_path)
            else:
                os.unlink(created_path)

    if target != root and target_argument in created_directories:
        try:
            os.rmdir(target)
        except OSError:
            pass

    for created_directory in created_directories:
        real_directory = os.path.realpath(created_directory)
        try:
            inside_root = os.path.commonpath([root, real_directory]) == root
        except ValueError:
            inside_root = False
        if (inside_root and real_directory != root
                and not os.path.islink(created_directory)):
            try:
                os.rmdir(real_directory)
            except OSError:
                pass


def wordpress_certificate_is_current(certificate_path, now=None):
    """Return true only when the site's installed PEM certificate is current."""
    try:
        from OpenSSL import crypto
        with open(certificate_path, 'rb') as certificate_file:
            certificate = crypto.load_certificate(
                crypto.FILETYPE_PEM, certificate_file.read()
            )
        now = now or datetime.utcnow()
        not_before = datetime.strptime(
            certificate.get_notBefore().decode('ascii'), '%Y%m%d%H%M%SZ'
        )
        not_after = datetime.strptime(
            certificate.get_notAfter().decode('ascii'), '%Y%m%d%H%M%SZ'
        )
        return not_before <= now < not_after
    except Exception:
        return False


def build_directory_probe(path):
    """Build a bounded probe that emits one byte per top-level entry."""
    return (
        'find %s -mindepth 1 -maxdepth 1 -printf x | head -c 4'
        % shlex.quote(path)
    )


def directory_allows_install(command_succeeded, output, maximum_entries=3):
    """Fail closed if a website directory cannot be inspected safely."""
    if not command_succeeded or not isinstance(output, str):
        return False
    return len(output) <= maximum_entries


def build_wordpress_core_install_command(version, destination, php_binary):
    """Download, conflict-check, extract, and checksum a WordPress release."""
    version = str(version).strip()
    if WORDPRESS_VERSION.fullmatch(version) is None:
        raise ValueError('Invalid WordPress version selected.')

    archive_url = 'https://wordpress.org/wordpress-%s.tar.gz' % version
    php_binary = shlex.quote(php_binary)
    destination = shlex.quote(destination)

    return (
        "destination=%s; php_binary=%s; "
        "archive=$(mktemp /tmp/cyberpanel-wordpress.XXXXXX.tar.gz) || exit 1; "
        "members=$(mktemp /tmp/cyberpanel-wordpress-members.XXXXXX) || exit 1; "
        "trap 'rm -f \"$archive\" \"$members\"' EXIT; "
        "curl -fsSL --retry 3 --connect-timeout 20 %s -o \"$archive\" && "
        "tar -tzf \"$archive\" > \"$members\" && "
        "while IFS= read -r member || [ -n \"$member\" ]; do "
        "case \"$member\" in wordpress/*) relative=${member#wordpress/} ;; "
        "*) printf 'Invalid WordPress archive path: %%s\\n' \"$member\"; exit 1 ;; esac; "
        "[ -n \"$relative\" ] || continue; "
        "case \"/$relative/\" in *'/../'*|*'/./'*) "
        "printf 'Unsafe WordPress archive path: %%s\\n' \"$relative\"; exit 1 ;; esac; "
        "case \"$relative\" in */) "
        "relative=${relative%%/}; "
        "if [ -e \"$destination/$relative\" ] || [ -L \"$destination/$relative\" ]; then "
        "if [ -d \"$destination/$relative\" ] && [ ! -L \"$destination/$relative\" ]; "
        "then continue; else printf 'WordPress path conflicts with existing content: %%s\\n' "
        "\"$relative\"; exit 1; fi; fi ;; "
        "*) if [ -e \"$destination/$relative\" ] || [ -L \"$destination/$relative\" ]; "
        "then printf 'WordPress path conflicts with existing content: %%s\\n' \"$relative\"; "
        "exit 1; fi ;; esac; "
        "done < \"$members\" && "
        "tar --keep-old-files -xzf \"$archive\" --strip-components=1 --no-same-owner "
        "--no-same-permissions -C \"$destination\" && "
        "$php_binary -d error_reporting=0 /usr/bin/wp core verify-checksums "
        "--version=%s --path=\"$destination\" && "
        "echo 'Success: WordPress downloaded and verified.'"
    ) % (
        destination,
        php_binary,
        shlex.quote(archive_url),
        shlex.quote(version),
    )


def build_wordpress_config_command(php_binary, destination, database, user, password, host):
    """Preserve each configuration value as a single literal WP-CLI argument."""
    arguments = [php_binary, '-d', 'error_reporting=0', '/usr/bin/wp', 'core', 'config',
                 '--dbname=' + database, '--dbuser=' + user, '--dbpass=' + password,
                 '--dbhost=' + host, '--dbprefix=wp_', '--path=' + destination]
    return ' '.join(shlex.quote(str(argument)) for argument in arguments)


def build_wordpress_site_install_command(php_binary, destination, url, title, user, password, email):
    """Quote every site field before the existing shell execution boundary."""
    arguments = [php_binary, '-d', 'error_reporting=0', '/usr/bin/wp', 'core', 'install',
                 '--url=' + url, '--title=' + title, '--admin_user=' + user,
                 '--admin_password=' + password, '--admin_email=' + email,
                 '--path=' + destination]
    return ' '.join(shlex.quote(str(argument)) for argument in arguments)


def wrap_wordpress_site_shell_script(script):
    """Keep a complete multi-command script beneath the site's sudo boundary."""
    return 'sh -c ' + shlex.quote(script)


def build_wordpress_config_password_command(php_binary, destination, password):
    """Use config-set's PHP literal serialization after config-create's escaping."""
    arguments = [php_binary, '-d', 'error_reporting=0', '/usr/bin/wp',
                 'config', 'set', 'DB_PASSWORD', password, '--type=constant',
                 '--path=' + destination]
    return ' '.join(shlex.quote(str(argument)) for argument in arguments)
