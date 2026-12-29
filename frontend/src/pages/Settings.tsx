import { NavLink, Outlet } from "react-router-dom";

/** Settings layout: the menu beside whichever section route is open. */
export default function Settings() {
  return (
    <div className="page gutter settings">
      <div>
        <h1>Settings</h1>
        <nav aria-label="Settings">
          <NavLink to="/account/sessions">Sessions</NavLink>
          <NavLink to="/account/password">Password</NavLink>
          <NavLink to="/account/two-factor">Two-factor</NavLink>
          <NavLink to="/account/delete" className="danger">
            Delete account
          </NavLink>
        </nav>
      </div>
      <Outlet />
    </div>
  );
}
