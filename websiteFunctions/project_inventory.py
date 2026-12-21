"""Read-only project evidence. Never execute project code or follow directory links."""
import os
import re
from itertools import islice

ROOTS = (('/usr/local/lsws/conf/vhosts', 'LiteSpeed'),
         ('/etc/nginx/sites-enabled', 'Nginx'),
         ('/etc/apache2/sites-enabled', 'Apache'),
         ('/home', 'Project'), ('/opt', 'Project'), ('/srv', 'Project'),
         ('/var/www', 'Project'))
MARKERS = ('package.json', 'manage.py', 'pyproject.toml', 'composer.json',
           'docker-compose.yml', 'docker-compose.yaml', 'compose.yaml',
           'compose.yml', 'wp-config.php', 'requirements.txt', 'go.mod')


def discover(known, roots=ROOTS):
    candidates, skipped = [], []
    for root, kind in roots:
        try:
            if os.path.realpath(root) != root:
                skipped.append(root)
                continue
            with os.scandir(root) as entries:
                for index, entry in enumerate(islice(entries, 501)):
                    if index == 500:
                        skipped.append(root)
                        break
                    name = entry.name
                    if not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9._-]{0,199}', name):
                        continue
                    if kind in ('Apache', 'Nginx'):
                        if not (entry.is_file()):
                            continue
                        name = re.sub(r'\.conf$', '', name)
                    elif not entry.is_dir(follow_symlinks=False):
                        continue
                    elif kind == 'Project':
                        if not any(os.path.isfile(os.path.join(entry.path, marker))
                                   for marker in MARKERS):
                            continue
                    if name.lower() not in known:
                        candidates.append((name, kind, root))
        except FileNotFoundError:
            continue
        except OSError:
            skipped.append(root)
    return sorted(candidates), skipped


def inventory():
    from websiteFunctions.models import Websites, ChildDomains, aliasDomains, DockerSites
    rows = [(name, 'Website', '') for name in Websites.objects.values_list('domain', flat=True)]
    for model, field, kind in ((ChildDomains, 'domain', 'Child domain'),
                               (aliasDomains, 'aliasDomain', 'Alias'),
                               (DockerSites, 'admin__domain', 'Docker')):
        parent = 'admin__domain' if model == DockerSites else 'master__domain'
        for name, host in model.objects.values_list(field, parent):
            rows.append((name, kind, host if host != name else ''))
    candidates, skipped = discover({row[0].lower() for row in rows})
    return {'managed': sorted(set(rows)), 'candidates': candidates, 'skipped': skipped}
