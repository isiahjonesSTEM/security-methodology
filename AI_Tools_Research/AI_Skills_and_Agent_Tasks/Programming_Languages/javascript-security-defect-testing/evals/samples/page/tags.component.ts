// Sample file of the skill. Lines with EXPECT hold a defect on purpose. Do not use this code.
import { Component, OnInit } from '@angular/core';
import { TagService } from './tag.service';

@Component({ selector: 'app-tags', template: '<p>{{ value }}</p>' })
export class TagsComponent implements OnInit {
  value = 0;

  constructor(private readonly tags: TagService) {}

  ngOnInit(): void {
    this.tags.changes$.subscribe((v) => { this.value = v; }); // EXPECT JS-FRM-09 JS-HMI-04
  }
}
