package service

import (
	"context"

	"github.com/kryptokrates/nektar-core/memengine"

	"github.com/kryptokrates/nektar-memory/internal/todos"
)

type todoStore struct{ a *App }

func (s todoStore) Spaces(context.Context) ([]string, error) { return s.a.Engine.ListUserShards() }

func (s todoStore) ReadFile(ctx context.Context, space, path string) (string, bool) {
	v, err := s.a.ReadSpaceFile(ctx, space, "", "", path, false)
	if err != nil {
		return "", false
	}
	return v.Text, true
}

func (s todoStore) WriteFile(ctx context.Context, space, path, text string) error {
	_, err := s.a.Remember(ctx, "owner", memengine.RememberInput{Shard: space, Path: path, Text: text, Level: memengine.DefaultPrivateNoteLevel})
	return err
}

// ListTodos returns open todos across Spaces (own todos.md items + agent ::PROGRESS next items).
func (a *App) ListTodos(ctx context.Context, includeDone bool) ([]todos.Item, error) {
	return todos.List(ctx, todoStore{a}, includeDone)
}

// AddTodo appends a todo to a Space's todos.md.
func (a *App) AddTodo(ctx context.Context, space, text string) (todos.Item, error) {
	return todos.Add(ctx, todoStore{a}, space, text)
}

// CompleteTodo ticks a todo without ever editing signed handoff blocks.
func (a *App) CompleteTodo(ctx context.Context, space, id string) (todos.Item, error) {
	return todos.Complete(ctx, todoStore{a}, space, id)
}
