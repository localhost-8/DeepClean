import time

from core import hardening, winapi
from core.model import ActionResult, Finding

NT = winapi.NT


def scan_protection(app):
    """Проверить состояние защиты системы и вернуть список Finding (M52).

    Собирает аудит hosts, подозрительные правила брандмауэра, отчёт
    политик, сброс сети (усиленный при high-риске в hosts) и предложении
    быстрой проверки Defender. Все действия требуют подтверждения;
    Defender не отключается, только предлагается его запуск.
    """
    m = 'M52'
    out = []
    hosts = hardening.audit_hosts(app)
    out.extend(hosts)
    out.extend(hardening.firewall_suspicious(app))
    out.extend(hardening.policy_report(app))
    heavy = any(f.risk == 'high' for f in hosts)
    out.extend(hardening.network_reset_findings(app, heavy=heavy))
    out.extend(hardening.defender_scan_finding(app))
    if not out:
        out.append(Finding(module=m, kind='report', target='protection', name='Проверка защиты', action='report',
                           detail='проблем не найдено'))
    return out


def clean_protection(app, findings):
    """Выполнить защитные действия по находкам M52.

    hosts_restore восстанавливает hosts с сохранением резервной копии,
    fwrule_delete удаляет правило брандмауэра, policy_fix применяет
    исправление политики, defender_scan запускает быстрое сканирование
    Defender (защита не отключается). В dry_run только имитация;
    возвращает ActionResult.
    """
    r = ActionResult(module='M52', name='Защита и сеть')
    r.started = time.time()
    for f in findings:
        r.total += 1
        try:
            if f.action == 'hosts_restore':
                if app.dry_run:
                    r.done += 1
                    continue
                ok, backup = hardening.restore_hosts(app)
                r.done += 1 if ok else 0
                r.failed += 0 if ok else 1
                if backup:
                    r.errors.append(f'hosts сохранён: {backup}')
            elif f.action == 'fwrule_delete':
                if app.dry_run:
                    r.done += 1
                    continue
                ok = hardening.delete_firewall_rule(f.target)
                r.done += 1 if ok else 0
                r.failed += 0 if ok else 1
            elif f.action == 'policy_fix':
                if app.dry_run:
                    r.done += 1
                    continue
                ok = hardening.apply_policy_fix(f.extra.get('policy'))
                r.done += 1 if ok else 0
                r.failed += 0 if ok else 1
            elif f.action == 'defender_scan':
                if app.dry_run:
                    r.done += 1
                    continue
                app.progress.info('идёт быстрая проверка Defender (может занять несколько минут)')
                ok = hardening.run_defender_scan(f.extra.get('cmd'))
                r.done += 1 if ok else 0
                r.failed += 0 if ok else 1
            else:
                st = app.engine.execute(f)
                status = st.get('status', 'done')
                r.done += 1 if status in ('done', 'dry') else 0
                r.failed += 0 if status in ('done', 'dry') else 1
        except Exception as e:
            r.failed += 1
            r.errors.append(f'{f.target}: {e}')
    r.finished = time.time()
    return r
