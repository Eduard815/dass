# Fila asta audit.py e un wrapper pentru audit logs

from models import insert_audit_log


# este apelata din auth.py de fiecare data cand se intampla ceva important in aplicatie
def log_event(user_id, action, resource="auth", resource_id=None, ip_address=None):
    insert_audit_log(
        user_id=user_id,
        action=action,
        resource=resource,
        resource_id=str(resource_id) if resource_id is not None else None,
        ip_address=ip_address
    )
