// Sample file of the skill. Lines with EXPECT hold a defect on purpose. Do not use this code.
import { Body, Controller, Post, UseGuards } from '@nestjs/common';
import { JwtAuthGuard } from './jwt.guard';
import { UserModel } from './user.model';

@Controller('users')
@UseGuards(JwtAuthGuard)
export class UsersController {
  @Post()
  async create(@Body() body: unknown): Promise<string> {
    const user = await UserModel.create(body); // EXPECT JS-FRM-03
    return user.id;
  }
}
