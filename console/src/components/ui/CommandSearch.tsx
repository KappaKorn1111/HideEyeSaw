import { useId, useMemo, useState, type KeyboardEvent, type SyntheticEvent } from "react";
import { useNavigate } from "react-router-dom";
import { CONSOLE_ROUTES } from "../../navigation/routes";

export interface CommandSearchProps {
  readonly onNavigate?: () => void;
}

/** Optional command/search bar for jumping to functional console areas. */
export function CommandSearch({ onNavigate }: CommandSearchProps) {
  const id = useId();
  const listId = `${id}-list`;
  const navigate = useNavigate();
  const [query, setQuery] = useState("");
  const [activeIndex, setActiveIndex] = useState(0);

  const matches = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) {
      return CONSOLE_ROUTES;
    }
    return CONSOLE_ROUTES.filter(
      (route) =>
        route.label.toLowerCase().includes(q) ||
        route.description.toLowerCase().includes(q) ||
        route.path.includes(q),
    );
  }, [query]);

  function go(path: string): void {
    void navigate(path);
    setQuery("");
    onNavigate?.();
  }

  function onSubmit(event: SyntheticEvent<HTMLFormElement>): void {
    event.preventDefault();
    const target = matches[activeIndex] ?? matches[0];
    if (target) {
      go(target.path);
    }
  }

  function onKeyDown(event: KeyboardEvent<HTMLInputElement>): void {
    if (event.key === "ArrowDown") {
      event.preventDefault();
      setActiveIndex((i) => Math.min(i + 1, Math.max(0, matches.length - 1)));
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      setActiveIndex((i) => Math.max(i - 1, 0));
    } else if (event.key === "Home") {
      event.preventDefault();
      setActiveIndex(0);
    } else if (event.key === "End") {
      event.preventDefault();
      setActiveIndex(Math.max(0, matches.length - 1));
    }
  }

  return (
    <form className="hes-command" role="search" onSubmit={onSubmit}>
      <label className="hes-visually-hidden" htmlFor={id}>
        Jump to console area
      </label>
      <input
        id={id}
        type="search"
        role="combobox"
        className="hes-command__input"
        placeholder="Jump to area…"
        value={query}
        autoComplete="off"
        aria-autocomplete="list"
        aria-controls={listId}
        aria-expanded={query.length > 0}
        aria-haspopup="listbox"
        onChange={(event) => {
          setQuery(event.target.value);
          setActiveIndex(0);
        }}
        onKeyDown={onKeyDown}
      />
      <ul
        id={listId}
        className="hes-command__list"
        role="listbox"
        hidden={query.length === 0}
      >
        {query.length === 0 ? null : matches.length === 0 ? (
          <li className="hes-command__empty" role="option" aria-selected={false}>
            No matching areas
          </li>
        ) : (
          matches.map((route, index) => (
            <li key={route.id} role="option" aria-selected={index === activeIndex}>
              <button
                type="button"
                className={
                  index === activeIndex
                    ? "hes-command__option hes-command__option--active"
                    : "hes-command__option"
                }
                onClick={() => {
                  go(route.path);
                }}
              >
                <span>{route.label}</span>
                <span className="hes-mono hes-text-muted">{route.path}</span>
              </button>
            </li>
          ))
        )}
      </ul>
    </form>
  );
}
