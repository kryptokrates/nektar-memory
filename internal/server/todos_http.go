package server

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

func (s *Server) registerTodoRoutes() {
	s.mux.HandleFunc("GET /v1/todos", s.handleListTodos)
	s.mux.HandleFunc("POST /v1/todos", s.handleAddTodo)
	s.mux.HandleFunc("POST /v1/todos/done", s.handleCompleteTodo)
}

func (s *Server) handleListTodos(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	items, err := s.App.ListTodos(r.Context(), r.URL.Query().Get("done") == "1")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"count": len(items), "todos": items})
}

type todoRequest struct {
	Space string `json:"space"`
	Text  string `json:"text"`
	ID    string `json:"id"`
}

func decodeTodoRequest(w http.ResponseWriter, r *http.Request) (todoRequest, bool) {
	var req todoRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return req, false
	}
	req.Space = strings.TrimSpace(req.Space)
	return req, true
}

func (s *Server) handleAddTodo(w http.ResponseWriter, r *http.Request) {
	req, ok := decodeTodoRequest(w, r)
	if !ok {
		return
	}
	item, err := s.App.AddTodo(r.Context(), req.Space, req.Text)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	s.publishEvent("todos", "added", map[string]any{"space": req.Space})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "todo": item})
}

func (s *Server) handleCompleteTodo(w http.ResponseWriter, r *http.Request) {
	req, ok := decodeTodoRequest(w, r)
	if !ok {
		return
	}
	item, err := s.App.CompleteTodo(r.Context(), req.Space, strings.TrimSpace(req.ID))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	s.publishEvent("todos", "completed", map[string]any{"space": req.Space, "id": req.ID})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "todo": item})
}
