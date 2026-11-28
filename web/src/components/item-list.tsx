import type { ReactNode } from "react";
import styles from "./item-list.module.css";

/** A list of ItemRow. */
export function ItemList({ children, label, className }: { children: ReactNode; label?: string; className?: string }) {
  return <ul className={[styles.list, className].filter(Boolean).join(" ")} aria-label={label}>{children}</ul>;
}

/**
 * One row: title (text, optionally with badges or code beside it), description, any extra content, then a line of badges and quiet meta text; actions sit on
 * the right and drop below the content on narrow screens. Every slot is optional and takes any node.
 */
export function ItemRow({ title, description, badges, meta, actions, children }: {
  title?: ReactNode;
  description?: ReactNode;
  badges?: ReactNode;
  meta?: ReactNode;
  actions?: ReactNode;
  children?: ReactNode;
}) {
  return (
    <li className={styles.row}>
      <div className={styles.main}>
        {title != null && title !== false && <div className={styles.title}>{title}</div>}
        {description != null && description !== false && description !== "" && <p className={styles.description}>{description}</p>}
        {children}
        {(badges || meta) && (
          <div className={styles.badges}>
            {badges}
            {meta && <span className={styles.meta}>{meta}</span>}
          </div>
        )}
      </div>
      {actions && <ItemActions>{actions}</ItemActions>}
    </li>
  );
}

/** A row of buttons, for ItemRow or a table cell. */
export function ItemActions({ children }: { children: ReactNode }) {
  return <div className={styles.actions}>{children}</div>;
}
