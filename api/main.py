import os
from datetime import datetime, timedelta
import urllib.parse
from fastapi import FastAPI, Depends, HTTPException, Body
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, JSONResponse
from sqlalchemy.orm import Session
from sqlalchemy import func

import models
import classifier
from database import engine, Base, get_db
from models import DomainList, ScanLog, ReportedSite

# Create tables
Base.metadata.create_all(bind=engine)

app = FastAPI(title="PhishAlert API", version="1.0.0")

# Enable CORS for Chrome Extension requests
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Allow all sources including chrome-extension://
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Populate database with initial whitelist domains if empty
@app.on_event("startup")
def prefill_database():
    db = next(get_db())
    try:
        if db.query(DomainList).count() == 0:
            initial_whitelist = [
                "google.com", "github.com", "microsoft.com", "youtube.com", 
                "netflix.com", "apple.com", "amazon.com", "facebook.com", 
                "linkedin.com", "twitter.com", "gmail.com", "wikipedia.org",
                "stackoverflow.com", "yahoo.com", "zoom.us", "dropbox.com",
                "medium.com", "slack.com", "reddit.com", "openai.com"
            ]
            for domain in initial_whitelist:
                db_domain = DomainList(
                    domain=domain,
                    list_type="whitelist",
                    reason="Initial trusted system domain",
                    created_at=datetime.utcnow()
                )
                db.add(db_domain)
            db.commit()
    except Exception as e:
        print(f"Error during DB initialization: {e}")
    finally:
        db.close()

# Pydantic schemas (inline for simplicity)
from pydantic import BaseModel, HttpUrl

class URLCheckRequest(BaseModel):
    url: str

class URLReportRequest(BaseModel):
    url: str
    reason: str = "User flagged phishing / unsafe website"

class DomainManageRequest(BaseModel):
    domain: str
    list_type: str  # 'whitelist' or 'blacklist'
    reason: str = ""

@app.post("/api/check")
def check_url(payload: URLCheckRequest, db: Session = Depends(get_db)):
    url = payload.url.strip()
    if not url:
        raise HTTPException(status_code=400, detail="URL cannot be empty")
    
    # Parse domain
    try:
        parsed = urllib.parse.urlparse(url)
        domain = parsed.netloc.lower()
        if ":" in domain:
            domain = domain.split(":")[0]
        if not domain:
            # Try parsing without scheme
            if not url.startswith(("http://", "https://")):
                parsed = urllib.parse.urlparse("http://" + url)
                domain = parsed.netloc.lower()
                if ":" in domain:
                    domain = domain.split(":")[0]
    except Exception:
        raise HTTPException(status_code=400, detail="Failed to parse URL")

    if not domain:
        raise HTTPException(status_code=400, detail="Invalid domain in URL")

    # Run check
    score, status, reasons = classifier.check_url(url, db)

    # Save to ScanLog
    log_entry = ScanLog(
        url=url,
        domain=domain,
        score=score,
        status=status,
        reason=", ".join(reasons),
        created_at=datetime.utcnow()
    )
    db.add(log_entry)
    db.commit()
    db.refresh(log_entry)

    return {
        "id": log_entry.id,
        "url": url,
        "domain": domain,
        "score": score,
        "status": status,
        "reasons": reasons,
        "timestamp": log_entry.created_at.isoformat()
    }

@app.post("/api/report")
def report_url(payload: URLReportRequest, db: Session = Depends(get_db)):
    url = payload.url.strip()
    if not url:
        raise HTTPException(status_code=400, detail="URL cannot be empty")

    try:
        parsed = urllib.parse.urlparse(url)
        domain = parsed.netloc.lower()
        if ":" in domain:
            domain = domain.split(":")[0]
        if not domain and not url.startswith(("http://", "https://")):
            parsed = urllib.parse.urlparse("http://" + url)
            domain = parsed.netloc.lower()
            if ":" in domain:
                domain = domain.split(":")[0]
    except Exception:
        raise HTTPException(status_code=400, detail="Failed to parse URL")

    if not domain:
        raise HTTPException(status_code=400, detail="Invalid domain in URL")

    # Add to ReportedSite
    report_entry = ReportedSite(
        url=url,
        domain=domain,
        reason=payload.reason,
        created_at=datetime.utcnow()
    )
    db.add(report_entry)

    # Add to Blacklist if not already present
    exists = db.query(DomainList).filter(
        DomainList.domain == domain,
        DomainList.list_type == "blacklist"
    ).first()

    if not exists:
        blacklist_entry = DomainList(
            domain=domain,
            list_type="blacklist",
            reason=f"User Report: {payload.reason}",
            created_at=datetime.utcnow()
        )
        db.add(blacklist_entry)

    db.commit()

    return {"message": "Website successfully reported and added to blacklist", "domain": domain}

@app.get("/api/stats")
def get_stats(db: Session = Depends(get_db)):
    total_scans = db.query(ScanLog).count()
    dangerous_scans = db.query(ScanLog).filter(ScanLog.status == "dangerous").count()
    suspicious_scans = db.query(ScanLog).filter(ScanLog.status == "suspicious").count()
    safe_scans = db.query(ScanLog).filter(ScanLog.status == "safe").count()
    total_reports = db.query(ReportedSite).count()

    # Get scan distribution data for charts (last 7 days scan counts)
    daily_stats = []
    today = datetime.utcnow().date()
    for i in range(6, -1, -1):
        day = today - timedelta(days=i)
        day_start = datetime.combine(day, datetime.min.time())
        day_end = datetime.combine(day, datetime.max.time())
        
        scans_count = db.query(ScanLog).filter(ScanLog.created_at >= day_start, ScanLog.created_at <= day_end).count()
        threats_count = db.query(ScanLog).filter(
            ScanLog.created_at >= day_start, 
            ScanLog.created_at <= day_end, 
            ScanLog.status.in_(["dangerous", "suspicious"])
        ).count()
        
        daily_stats.append({
            "date": day.strftime("%b %d"),
            "scans": scans_count,
            "threats": threats_count
        })

    # Top 5 most active domain scans
    top_scanned = db.query(
        ScanLog.domain, 
        func.count(ScanLog.id).label("count"),
        func.max(ScanLog.status).label("status")
    ).group_by(ScanLog.domain).order_by(func.count(ScanLog.id).desc()).limit(5).all()

    top_scanned_list = [
        {"domain": row.domain, "count": row.count, "status": row.status} 
        for row in top_scanned
    ]

    return {
        "total_scans": total_scans,
        "dangerous_scans": dangerous_scans,
        "suspicious_scans": suspicious_scans,
        "safe_scans": safe_scans,
        "total_reports": total_reports,
        "daily_stats": daily_stats,
        "top_scanned": top_scanned_list
    }

@app.get("/api/logs")
def get_logs(db: Session = Depends(get_db)):
    logs = db.query(ScanLog).order_by(ScanLog.created_at.desc()).limit(100).all()
    return logs

@app.delete("/api/logs")
def clear_logs(db: Session = Depends(get_db)):
    db.query(ScanLog).delete()
    db.commit()
    return {"message": "Scan history logs cleared successfully"}

@app.get("/api/lists")
def get_lists(db: Session = Depends(get_db)):
    whitelist = db.query(DomainList).filter(DomainList.list_type == "whitelist").all()
    blacklist = db.query(DomainList).filter(DomainList.list_type == "blacklist").all()
    return {
        "whitelist": whitelist,
        "blacklist": blacklist
    }

@app.post("/api/lists")
def manage_list(payload: DomainManageRequest, db: Session = Depends(get_db)):
    domain = payload.domain.lower().strip()
    if not domain:
        raise HTTPException(status_code=400, detail="Domain name is required")
        
    # Delete existing entries for this domain to avoid integrity conflicts
    db.query(DomainList).filter(DomainList.domain == domain).delete()
    
    new_entry = DomainList(
        domain=domain,
        list_type=payload.list_type,
        reason=payload.reason,
        created_at=datetime.utcnow()
    )
    db.add(new_entry)
    db.commit()
    db.refresh(new_entry)
    
    return {"message": f"Successfully added {domain} to {payload.list_type}", "entry": new_entry}

@app.delete("/api/lists/{domain_id}")
def delete_from_list(domain_id: int, db: Session = Depends(get_db)):
    entry = db.query(DomainList).filter(DomainList.id == domain_id).first()
    if not entry:
        raise HTTPException(status_code=404, detail="Domain list entry not found")
    
    db.delete(entry)
    db.commit()
    return {"message": "Domain removed from list successfully"}

# Serve the static files for the Dashboard
# First check if the folder static exists, otherwise create it
static_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
os.makedirs(static_dir, exist_ok=True)

# Mount files
app.mount("/static", StaticFiles(directory=static_dir), name="static")

@app.get("/")
@app.get("/dashboard")
def read_index():
    index_file = os.path.join(static_dir, "index.html")
    if not os.path.exists(index_file):
        # We will create this file in the next steps, so return a placeholder first if requested
        return JSONResponse(status_code=200, content={"message": "FastAPI is running. Dashboard is compiling."})
    return FileResponse(index_file)
