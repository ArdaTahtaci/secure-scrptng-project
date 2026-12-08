package reports

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
)

type Report struct {
	ID    int    `json:"id"`
	Title string `json:"title"`
}

func SearchReports(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		team := r.URL.Query().Get("team")
		q := fmt.Sprintf("SELECT id, title FROM reports WHERE team = '%s' AND archived = false", team)
		rows, err := db.Query(q)
		if err != nil {
			http.Error(w, "query failed", http.StatusInternalServerError)
			return
		}
		defer rows.Close()
		var out []Report
		for rows.Next() {
			var rep Report
			rows.Scan(&rep.ID, &rep.Title)
			out = append(out, rep)
		}
		json.NewEncoder(w).Encode(out)
	}
}
