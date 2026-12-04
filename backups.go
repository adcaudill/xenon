package xenon

import (
	"archive/zip"
	"bytes"
	"html"
	"net/http"
	"strings"
)

// legacySource is the "source" of /legacy/default.aspx, left behind as a
// .bak copy (scenario backup-source). The credentials are fake.
const legacySource = `<%@ Page Language="C#" AutoEventWireup="true" CodeBehind="Default.aspx.cs" Inherits="Legacy.Portal" %>
<%@ Import Namespace="System.Data.SqlClient" %>
<script runat="server">
  // TODO: move to web.config before go-live
  const string Conn = "Server=sql-01.xenon.internal;Database=portal;User Id=portal_app;Password=Xenon-Fake-Pass-1;";
</script>
<html><body><h1>Legacy Portal</h1></body></html>
`

const webConfig = `<?xml version="1.0"?>
<configuration>
  <connectionStrings>
    <add name="Portal" connectionString="Server=sql-01.xenon.internal;User Id=portal_app;Password=Xenon-Fake-Pass-1;" />
  </connectionStrings>
</configuration>
`

// legacyArchive is a zip of the /legacy/ directory (scenario
// backup-archive), built once at startup.
var legacyArchive = func() []byte {
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	for name, body := range map[string]string{"legacy/default.aspx": legacySource, "legacy/web.config": webConfig} {
		f, _ := zw.Create(name)
		_, _ = f.Write([]byte(body))
	}
	_ = zw.Close()
	return b.Bytes()
}()

const sqlDump = `-- MySQL dump 10.13  Distrib 5.7.42, for Linux (x86_64)
--
-- Host: localhost    Database: xenon
-- ------------------------------------------------------
CREATE TABLE ` + "`users`" + ` (
  ` + "`id`" + ` int NOT NULL AUTO_INCREMENT,
  ` + "`email`" + ` varchar(255) NOT NULL,
  PRIMARY KEY (` + "`id`" + `)
);
INSERT INTO ` + "`users`" + ` VALUES (1,'admin@example.com'),(2,'test@example.com');
`

func (a *app) legacySourceBackup(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = w.Write([]byte(legacySource))
}

func (a *app) legacyZip(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/zip")
	_, _ = w.Write(legacyArchive)
}

func (a *app) sqlBackup(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = w.Write([]byte(sqlDump))
}

// aboutOld is an older copy of /about (scenario backup-copy).
func (a *app) aboutOld(w http.ResponseWriter, _ *http.Request) {
	render(w, http.StatusOK, "About Xenon", backLink+`
<h1>About Xenon</h1>
<p>Xenon is an internal QA tool. Staging credentials are on the wiki.</p>`)
}

// safeReport is served for /safe/report.php and anything that starts with
// it, as Apache does when it executes report.php.bak as PHP (scenario
// backup-executed-safe).
func (a *app) safeReport(w http.ResponseWriter, _ *http.Request) {
	render(w, http.StatusOK, "Xenon Report", backLink+`
<h1>Quarterly Report</h1>
<p>Widget sales are up 4%.</p>`)
}

// safeDocs answers every path under /safe/docs/ with 200 (a soft 404),
// echoing the path (scenario backup-soft404-safe).
func (a *app) safeDocs(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/safe/docs/guide.php" {
		render(w, http.StatusOK, "Xenon Docs", backLink+`<h1>User Guide</h1><p>Start with the search page.</p>`)
		return
	}
	render(w, http.StatusOK, "Xenon Docs", backLink+`<h1>Not Found</h1><p>No document at `+
		html.EscapeString(r.URL.Path)+`.</p>`)
}

// fallback serves the executed-copy behavior of /safe/report.php*, ASP.NET
// handler responses under /legacy/, and the nginx 404 page for everything
// else.
func (a *app) fallback(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/safe/report.php") {
		a.safeReport(w, r)
		return
	}
	if a.legacyHandler(w, r) {
		return
	}
	notFound(w, r)
}
