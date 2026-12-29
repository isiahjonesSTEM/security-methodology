// Sample file of the skill. Lines with EXPECT hold a defect on purpose. Do not use this code.
import React, { useEffect, useState } from 'react';

const API_KEY = import.meta.env.VITE_MAIL_API_KEY; // EXPECT JS-BRW-09

export function Alarm({ alarm }) {
  return <p dangerouslySetInnerHTML={{ __html: alarm.text }} />; // EXPECT JS-DOM-03
}

export function Level({ tag }) {
  const [value, setValue] = useState(null);
  useEffect(() => { // EXPECT JS-FRM-07
    const timer = setInterval(() => {
      fetch(`/api/tags/${encodeURIComponent(tag)}`, { headers: { 'x-key': API_KEY } })
        .then((r) => (r.ok ? r.json() : null)).then(setValue).catch(() => setValue(null));
    }, 1000);
    timer.count = 1;
  }, [tag]);
  return <p>{value}</p>;
}

export function List() {
  const [rows, setRows] = useState([]);
  const add = (row) => {
    rows.push(row); // EXPECT JS-FRM-08
    setRows(rows);
  };
  return <button type="button" onClick={() => add('x')}>{rows.length}</button>;
}
