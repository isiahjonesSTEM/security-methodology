// Size, dead code, notes and hidden letters.
package samples.quality

object Shared { // EXPECT KT-QLT-10
    var pump = 0
    var valve = 0
    var speed = 0
    var level = 0
    var user = ""
    var alarm = false
}

class PlantRules {
    private fun forgotten() = println("nobody") // EXPECT KT-QLT-02

    // TODO check the limit before the interlock is released // EXPECT KT-QLT-04
    fun high(pressure: Double): Boolean = pressure > 7.35 // EXPECT KT-QLT-06

    fun hidden(): String {
        val access = "user‮" // EXPECT KT-QLT-05
        return access
    }

    fun deep(a: List<List<Int>>): Int { // EXPECT KT-QLT-01
        var n = 0
        for (x in a) {
            for (y in x) {
                if (y > 1) {
                    while (n < y) {
                        if (n % 2 == 0) {
                            for (z in 0 until y) {
                                if (z == 3) {
                                    n += z
                                }
                            }
                        }
                        n += 1
                    }
                }
            }
        }
        return n
    }

    fun first(values: IntArray) {
        values[0] = values[0] + 3
        values[1] = values[1] + 4
        values[2] = values[2] + 5
        values[3] = values[3] + 6
        values[4] = values[4] + 7
        values[5] = values[5] + 8
        values[6] = values[6] + 9
        values[7] = values[7] + 10
        values[8] = values[8] + 11
        values[9] = values[9] + 12
        values[10] = values[10] + 13
        values[11] = values[11] + 14
        values[12] = values[12] + 15
        values[13] = values[13] + 16
        values[14] = values[14] + 17
        values[15] = values[15] + 18
        values[16] = values[16] + 19
        values[17] = values[17] + 20
        values[18] = values[18] + 21
        values[19] = values[19] + 22
        values[20] = values[20] + 23
        values[21] = values[21] + 24
        values[22] = values[22] + 25
        values[23] = values[23] + 26
        values[24] = values[24] + 27
        values[25] = values[25] + 28
    }

    fun second(values: IntArray) { // EXPECT KT-QLT-03
        values[0] = values[0] + 3
        values[1] = values[1] + 4
        values[2] = values[2] + 5
        values[3] = values[3] + 6
        values[4] = values[4] + 7
        values[5] = values[5] + 8
        values[6] = values[6] + 9
        values[7] = values[7] + 10
        values[8] = values[8] + 11
        values[9] = values[9] + 12
        values[10] = values[10] + 13
        values[11] = values[11] + 14
        values[12] = values[12] + 15
        values[13] = values[13] + 16
        values[14] = values[14] + 17
        values[15] = values[15] + 18
        values[16] = values[16] + 19
        values[17] = values[17] + 20
        values[18] = values[18] + 21
        values[19] = values[19] + 22
        values[20] = values[20] + 23
        values[21] = values[21] + 24
        values[22] = values[22] + 25
        values[23] = values[23] + 26
        values[24] = values[24] + 27
        values[25] = values[25] + 28
    }
}
