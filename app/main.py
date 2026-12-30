from fastapi import FastAPI, Form, Request, Response, HTTPException, Depends
from pwdlib import PasswordHash
from fastapi.responses import RedirectResponse
from fastapi.templating import Jinja2Templates
import secrets
import calendar as calendar_module
from datetime import datetime, timedelta
from app.database import get_connection


hash_pass=PasswordHash.recommended()

app=FastAPI()

@app.on_event("startup")
def ensure_workspace_tables():
    conn = get_connection()
    cursor = conn.cursor()
    try:
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS tasks (
                id SERIAL PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                title VARCHAR(200) NOT NULL,
                description TEXT,
                status VARCHAR(20) NOT NULL DEFAULT 'pending',
                due_date DATE,
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS events (
                id SERIAL PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                title VARCHAR(200) NOT NULL,
                description TEXT,
                start_at TIMESTAMP NOT NULL,
                end_at TIMESTAMP,
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS reminders (
                id SERIAL PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                title VARCHAR(200) NOT NULL,
                description TEXT,
                remind_at TIMESTAMP NOT NULL,
                status VARCHAR(20) NOT NULL DEFAULT 'pending',
                event_id INTEGER REFERENCES events(id) ON DELETE CASCADE,
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        cursor.execute(
            """
            ALTER TABLE reminders
            ADD COLUMN IF NOT EXISTS event_id INTEGER REFERENCES events(id) ON DELETE CASCADE
            """
        )
        conn.commit()
    finally:
        cursor.close()
        conn.close()

@app.get("/")
def home():
    return RedirectResponse(url="/login", status_code=303)

templates=Jinja2Templates(directory="templates")

# users=[]
sessions={}

@app.get("/register")
def register_page(request:Request):
    return templates.TemplateResponse(
        request=request,
        name="register.html"
    )

@app.get("/login")
def login_page(request:Request):
    return templates.TemplateResponse(
        request=request,
        name="login.html"
    )


@app.post("/users")
def reg_user(
    username:str=Form(),
    full_name:str=Form(),
    email:str=Form(),
    password_hash:str=Form(),
):
    conn = get_connection()
    cursor = conn.cursor()
    try:
        hashed_password = hash_pass.hash(password_hash)
        cursor.execute(
            "INSERT INTO users (username, full_name, email, password_hash) VALUES (%s, %s, %s, %s)",
            (username, full_name, email, hashed_password)
        )
        conn.commit()
    finally:
        cursor.close()
        conn.close()
        
    return RedirectResponse(
        url="/login",
        status_code=303
    )


@app.post("/users/login")
def login_user(
    username:str=Form(),
    password:str=Form(),
    response: Response = None
):
    conn = get_connection()
    cursor = conn.cursor()
    try:
        cursor.execute(
            """
            select id, username, password_hash 
            from users
            where username=%s
            """,
            (username,)
            )
        user=cursor.fetchone()
    finally:
        cursor.close()
        conn.close()

    if not user:
        return{
            "message":"user not found"
        }

    user_id, username, password_hash = user
    if not hash_pass.verify(password, password_hash):
        return{
            "message":"invalid password"
        }

    session_id = secrets.token_urlsafe(32)
    sessions[session_id] = user_id

    response = RedirectResponse(
        url="/dashboard",
        status_code=303
    )

    response.set_cookie(
        key="session_id",
        value=session_id
    )

    return response

def get_current_user(request: Request):
    session_id = request.cookies.get("session_id")
    user_id = sessions.get(session_id)

    if not user_id:
        return None
    conn = get_connection()
    cursor = conn.cursor()

    try:
        cursor.execute(
            """
            SELECT id, username, full_name, email
            FROM users
            WHERE id = %s
            """,
            (user_id,)
        )

        user = cursor.fetchone()

    finally:
        cursor.close()
        conn.close()
    return user


def require_current_user(request: Request):
    user = get_current_user(request)
    if user is None:
        return RedirectResponse(url="/login", status_code=303)
    return user


@app.get("/profile")
def profile(
    request: Request,
    user=Depends(require_current_user)
):
    if isinstance(user, RedirectResponse):
        return user
    return templates.TemplateResponse(
        request=request,
        name="profile.html",
        context={
            "username": user[1],
            "full_name": user[2],
            "email": user[3]
        }
    )


@app.get("/dashboard")
def dashboard(
    request: Request,
    user=Depends(require_current_user)
):
    if isinstance(user, RedirectResponse):
        return user
    conn = get_connection()
    cursor = conn.cursor()

    try:
        # 1. Count active notes belonging to this user
        cursor.execute(
            """
            SELECT COUNT(*)
            FROM notes
            WHERE user_id = %s
              AND is_archived = FALSE
            """,
            (user[0],)
        )
        total_notes = cursor.fetchone()[0]

        # 2. Count saved links belonging to this user
        cursor.execute(
            """
            SELECT COUNT(*)
            FROM saved_links
            WHERE user_id = %s
            """,
            (user[0],)
        )
        total_links = cursor.fetchone()[0]

        cursor.execute(
            """
            SELECT COUNT(*)
            FROM tasks
            WHERE user_id = %s
              AND status = 'pending'
            """,
            (user[0],)
        )
        pending_tasks = cursor.fetchone()[0]

        cursor.execute(
            """
            SELECT COUNT(*)
            FROM reminders
            WHERE user_id = %s
              AND status = 'pending'
              AND remind_at >= CURRENT_TIMESTAMP
            """,
            (user[0],)
        )
        upcoming_reminders_count = cursor.fetchone()[0]

        cursor.execute(
            """
            SELECT COUNT(*)
            FROM events
            WHERE user_id = %s
              AND start_at >= CURRENT_TIMESTAMP
            """,
            (user[0],)
        )
        upcoming_events_count = cursor.fetchone()[0]

        # 3. Fetch the five most recently updated active notes
        cursor.execute(
            """
            SELECT id, title, content, created_at
            FROM notes
            WHERE user_id = %s
              AND is_archived = FALSE
            ORDER BY updated_at DESC
            LIMIT 5
            """,
            (user[0],)
        )
        recent_notes = cursor.fetchall()

        # 4. Fetch the five most recently saved links
        cursor.execute(
            """
            SELECT id, title, url, created_at
            FROM saved_links
            WHERE user_id = %s
            ORDER BY created_at DESC
            LIMIT 5
            """,
            (user[0],)
        )
        recent_links = cursor.fetchall()

        cursor.execute(
            """
            SELECT id, title, description, remind_at, status
            FROM reminders
            WHERE user_id = %s
              AND status = 'pending'
              AND remind_at >= CURRENT_TIMESTAMP
            ORDER BY remind_at ASC
            LIMIT 5
            """,
            (user[0],)
        )
        upcoming_reminders = cursor.fetchall()

        cursor.execute(
            """
            SELECT id, title, description, start_at, end_at
            FROM events
            WHERE user_id = %s
              AND start_at >= CURRENT_TIMESTAMP
            ORDER BY start_at ASC
            LIMIT 5
            """,
            (user[0],)
        )
        upcoming_events = cursor.fetchall()

    finally:
        cursor.close()
        conn.close()

    return templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={
            "username": user[1],
            "full_name": user[2],
            "total_notes": total_notes,
            "total_links": total_links,
            "pending_tasks": pending_tasks,
            "upcoming_reminders_count": upcoming_reminders_count,
            "upcoming_events_count": upcoming_events_count,
            "recent_notes": recent_notes,
            "recent_links": recent_links,
            "upcoming_reminders": upcoming_reminders,
            "upcoming_events": upcoming_events
        }
    )


@app.get("/tasks")
def show_tasks(
    request: Request,
    user=Depends(require_current_user)
):
    if isinstance(user, RedirectResponse):
        return user
    conn = get_connection()
    cursor = conn.cursor()

    try:
        cursor.execute(
            """
            SELECT id, title, description, status, due_date, created_at
            FROM tasks
            WHERE user_id = %s
            ORDER BY
                CASE WHEN status = 'completed' THEN 1 ELSE 0 END,
                created_at DESC
            """,
            (user[0],)
        )
        tasks = cursor.fetchall()
    finally:
        cursor.close()
        conn.close()

    total_tasks = len(tasks)
    completed_tasks = sum(1 for task in tasks if task[3] == "completed")

    return templates.TemplateResponse(
        request=request,
        name="tasks.html",
        context={
            "full_name": user[2],
            "tasks": tasks,
            "total_tasks": total_tasks,
            "completed_tasks": completed_tasks,
            "pending_tasks": total_tasks - completed_tasks
        }
    )


@app.post("/tasks")
def create_task(
    title: str = Form(),
    description: str = Form(default=""),
    due_date: str | None = Form(default=None),
    user=Depends(require_current_user)
):
    if isinstance(user, RedirectResponse):
        return user
    conn = get_connection()
    cursor = conn.cursor()

    try:
        cursor.execute(
            """
            INSERT INTO tasks (user_id, title, description, due_date)
            VALUES (%s, %s, %s, %s)
            """,
            (user[0], title, description, due_date or None)
        )
        conn.commit()
    finally:
        cursor.close()
        conn.close()

    return RedirectResponse(url="/tasks", status_code=303)


@app.post("/tasks/{task_id}/toggle")
def toggle_task(
    task_id: int,
    user=Depends(require_current_user)
):
    if isinstance(user, RedirectResponse):
        return user
    conn = get_connection()
    cursor = conn.cursor()

    try:
        cursor.execute(
            """
            UPDATE tasks
            SET status = CASE
                    WHEN status = 'completed' THEN 'pending'
                    ELSE 'completed'
                END,
                updated_at = CURRENT_TIMESTAMP
            WHERE id = %s AND user_id = %s
            """,
            (task_id, user[0])
        )
        conn.commit()
    finally:
        cursor.close()
        conn.close()

    return RedirectResponse(url="/tasks", status_code=303)


@app.post("/tasks/{task_id}/delete")
def delete_task(
    task_id: int,
    user=Depends(require_current_user)
):
    if isinstance(user, RedirectResponse):
        return user
    conn = get_connection()
    cursor = conn.cursor()

    try:
        cursor.execute(
            """
            DELETE FROM tasks
            WHERE id = %s AND user_id = %s
            """,
            (task_id, user[0])
        )
        conn.commit()
    finally:
        cursor.close()
        conn.close()

    return RedirectResponse(url="/tasks", status_code=303)


@app.get("/calendar")
def calendar(
    request: Request,
    month: str | None = None,
    user=Depends(require_current_user)
):
    if isinstance(user, RedirectResponse):
        return user
    try:
        selected_month = datetime.strptime(month, "%Y-%m") if month else datetime.now()
    except ValueError:
        selected_month = datetime.now()

    year = selected_month.year
    month_number = selected_month.month
    month_start = datetime(year, month_number, 1)
    if month_number == 12:
        next_month = datetime(year + 1, 1, 1)
    else:
        next_month = datetime(year, month_number + 1, 1)

    conn = get_connection()
    cursor = conn.cursor()

    try:
        cursor.execute(
            """
            SELECT id, title, description, start_at, end_at
            FROM events
            WHERE user_id = %s
              AND start_at >= %s
              AND start_at < %s
            ORDER BY start_at ASC
            """,
            (user[0], month_start, next_month)
        )
        events = cursor.fetchall()

        cursor.execute(
            """
            SELECT id, title, description, remind_at, status
            FROM reminders
            WHERE user_id = %s AND status = 'pending'
            ORDER BY remind_at ASC
            """,
            (user[0],)
        )
        reminders = cursor.fetchall()
    finally:
        cursor.close()
        conn.close()

    events_by_date = {}
    for event in events:
        events_by_date.setdefault(event[3].date(), []).append(event)

    calendar_days = []
    for week in calendar_module.monthcalendar(year, month_number):
        for day_number in week:
            day_date = datetime(year, month_number, day_number).date() if day_number else None
            calendar_days.append({
                "day": day_number,
                "date": day_date,
                "events": events_by_date.get(day_date, []) if day_date else []
            })

    previous_month = (month_start - timedelta(days=1)).strftime("%Y-%m")
    next_month_value = next_month.strftime("%Y-%m")

    return templates.TemplateResponse(
        request=request,
        name="calendar.html",
        context={
            "full_name": user[2],
            "calendar_days": calendar_days,
            "month_name": month_start.strftime("%B %Y"),
            "previous_month": previous_month,
            "next_month": next_month_value,
            "events": events,
            "reminders": reminders
        }
    )


@app.post("/calendar/events")
def create_event(
    title: str = Form(),
    description: str = Form(default=""),
    start_at: str = Form(),
    end_at: str | None = Form(default=None),
    reminder_enabled: bool = Form(default=False),
    reminder_minutes: int = Form(default=0),
    user=Depends(require_current_user)
):
    if isinstance(user, RedirectResponse):
        return user
    start_datetime = datetime.fromisoformat(start_at)
    end_datetime = datetime.fromisoformat(end_at) if end_at else None
    conn = get_connection()
    cursor = conn.cursor()

    try:
        cursor.execute(
            """
            INSERT INTO events (user_id, title, description, start_at, end_at)
            VALUES (%s, %s, %s, %s, %s)
            RETURNING id
            """,
            (user[0], title, description, start_datetime, end_datetime)
        )
        event_id = cursor.fetchone()[0]

        if reminder_enabled:
            reminder_at = start_datetime - timedelta(minutes=reminder_minutes)
            cursor.execute(
                """
                INSERT INTO reminders (
                    user_id, title, description, remind_at, event_id
                )
                VALUES (%s, %s, %s, %s, %s)
                """,
                (
                    user[0],
                    f"Reminder: {title}",
                    description,
                    reminder_at,
                    event_id
                )
            )

        conn.commit()
    finally:
        cursor.close()
        conn.close()

    return RedirectResponse(url="/calendar", status_code=303)


@app.post("/calendar/events/{event_id}/delete")
def delete_event(
    event_id: int,
    user=Depends(require_current_user)
):
    if isinstance(user, RedirectResponse):
        return user
    conn = get_connection()
    cursor = conn.cursor()

    try:
        cursor.execute(
            """
            DELETE FROM events
            WHERE id = %s AND user_id = %s
            """,
            (event_id, user[0])
        )
        conn.commit()
    finally:
        cursor.close()
        conn.close()

    return RedirectResponse(url="/calendar", status_code=303)


@app.get("/reminders")
def show_reminders(
    request: Request,
    user=Depends(require_current_user)
):
    if isinstance(user, RedirectResponse):
        return user
    conn = get_connection()
    cursor = conn.cursor()

    try:
        cursor.execute(
            """
            SELECT id, title, description, remind_at, status, created_at
            FROM reminders
            WHERE user_id = %s
            ORDER BY
                CASE WHEN status = 'completed' THEN 1 ELSE 0 END,
                remind_at ASC
            """,
            (user[0],)
        )
        reminders = cursor.fetchall()
    finally:
        cursor.close()
        conn.close()

    total_reminders = len(reminders)
    completed_reminders = sum(
        1 for reminder in reminders if reminder[4] == "completed"
    )

    return templates.TemplateResponse(
        request=request,
        name="reminders.html",
        context={
            "full_name": user[2],
            "reminders": reminders,
            "total_reminders": total_reminders,
            "pending_reminders": total_reminders - completed_reminders,
            "completed_reminders": completed_reminders
        }
    )


@app.post("/reminders")
def create_reminder(
    title: str = Form(),
    description: str = Form(default=""),
    remind_at: str = Form(),
    user=Depends(require_current_user)
):
    if isinstance(user, RedirectResponse):
        return user
    conn = get_connection()
    cursor = conn.cursor()

    try:
        cursor.execute(
            """
            INSERT INTO reminders (user_id, title, description, remind_at)
            VALUES (%s, %s, %s, %s)
            """,
            (user[0], title, description, remind_at)
        )
        conn.commit()
    finally:
        cursor.close()
        conn.close()

    return RedirectResponse(url="/reminders", status_code=303)


@app.post("/reminders/{reminder_id}/toggle")
def toggle_reminder(
    reminder_id: int,
    user=Depends(require_current_user)
):
    if isinstance(user, RedirectResponse):
        return user
    conn = get_connection()
    cursor = conn.cursor()

    try:
        cursor.execute(
            """
            UPDATE reminders
            SET status = CASE
                    WHEN status = 'completed' THEN 'pending'
                    ELSE 'completed'
                END,
                updated_at = CURRENT_TIMESTAMP
            WHERE id = %s AND user_id = %s
            """,
            (reminder_id, user[0])
        )
        conn.commit()
    finally:
        cursor.close()
        conn.close()

    return RedirectResponse(url="/reminders", status_code=303)


@app.post("/reminders/{reminder_id}/delete")
def delete_reminder(
    reminder_id: int,
    user=Depends(require_current_user)
):
    if isinstance(user, RedirectResponse):
        return user
    conn = get_connection()
    cursor = conn.cursor()

    try:
        cursor.execute(
            """
            DELETE FROM reminders
            WHERE id = %s AND user_id = %s
            """,
            (reminder_id, user[0])
        )
        conn.commit()
    finally:
        cursor.close()
        conn.close()

    return RedirectResponse(url="/reminders", status_code=303)



@app.get("/links")
def show_links(
    request: Request,
    user = Depends(require_current_user)
):  
    if isinstance(user, RedirectResponse):
        return user
    conn = get_connection()
    cursor = conn.cursor()
    try:
        cursor.execute(
            """
            select id, title, url, created_at
            from saved_links
            where user_id = %s
            order by created_at desc
            """,
            (user[0],)
        )
        links = cursor.fetchall()
    finally:
        cursor.close()
        conn.close()
    return templates.TemplateResponse(
        request=request,
        name="links.html",
        context={"links": links, "full_name": user[2]}
    )

@app.post("/links/{link_id}/delete")
def delete_link(
    link_id: int,
    user=Depends(require_current_user)
):
    if isinstance(user, RedirectResponse):
        return user
    conn = get_connection()
    cursor = conn.cursor()

    try:
        cursor.execute(
            """
            DELETE FROM saved_links
            WHERE id = %s AND user_id = %s
            """,
            (link_id, user[0])
        )
        conn.commit()
    finally:
        cursor.close()
        conn.close()

    return RedirectResponse(
        url="/links",
        status_code=303
    )

@app.post("/links")
def save_link(
    title: str = Form(),
    url: str = Form(),
    user = Depends(require_current_user)
):
    if isinstance(user, RedirectResponse):
        return user
    conn = get_connection()
    cursor = conn.cursor()

    try:
        cursor.execute(
            """
            INSERT INTO saved_links (user_id, title, url)
            VALUES (%s, %s, %s)
            """,
            (user[0], title, url)
        )
        conn.commit()

    finally:
        cursor.close()
        conn.close()

    return RedirectResponse(
        url="/links",
        status_code=303
    )

@app.post("/notes")
def create_note(
    title: str = Form(),
    content: str = Form(),
    user=Depends(require_current_user)
):
    if isinstance(user, RedirectResponse):
        return user
    conn = get_connection()
    cursor = conn.cursor()

    try:
        cursor.execute(
            """
            INSERT INTO notes (user_id, title, content)
            VALUES (%s, %s, %s)
            """,
            (user[0], title, content)
        )
        conn.commit()

    finally:
        cursor.close()
        conn.close()

    return RedirectResponse(
        url="/notes",
        status_code=303
    )    
@app.get("/notes")
def show_notes(
    request: Request,
    user=Depends(require_current_user)
):
    if isinstance(user, RedirectResponse):
        return user
    conn = get_connection()
    cursor = conn.cursor()

    try:
        cursor.execute(
            """
            SELECT id, title, content, created_at
            FROM notes
            WHERE user_id = %s
            AND is_archived = FALSE
            ORDER BY updated_at DESC
            """,
            (user[0],)
        )

        notes = cursor.fetchall()

    finally:
        cursor.close()
        conn.close()

    return templates.TemplateResponse(
        request=request,
        name="notes.html",
        context={"notes": notes, "full_name": user[2]}
    )

@app.post("/notes/{note_id}/update")
def update_note(
    note_id: int,
    title: str = Form(),
    content: str = Form(),
    user=Depends(require_current_user)
):
    if isinstance(user, RedirectResponse):
        return user
    conn = get_connection()
    cursor = conn.cursor()

    try:
        cursor.execute(
            """
            UPDATE notes
            SET title = %s,
                content = %s,
                updated_at = CURRENT_TIMESTAMP
            WHERE id = %s
              AND user_id = %s
              AND is_archived = FALSE
            """,
            (title, content, note_id, user[0])
        )
        conn.commit()

    finally:
        cursor.close()
        conn.close()

    return RedirectResponse(
        url="/notes",
        status_code=303
    )


@app.get("/logout")
def logout(request: Request):

    session_id=request.cookies.get("session_id")

    if session_id:
        sessions.pop(session_id, None)

    response = RedirectResponse(
        url="/login",
        status_code=303
    )
    response.delete_cookie("session_id")

    return response

@app.get("/profile")
def profile(user = Depends(require_current_user)):
    if isinstance(user, RedirectResponse):
        return user
    return {
        "username": user[1],
        "full_name": user[2],
        "email": user[3]
    }

