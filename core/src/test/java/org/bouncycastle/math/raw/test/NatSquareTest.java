package org.bouncycastle.math.raw.test;

import java.math.BigInteger;
import java.security.SecureRandom;

import junit.framework.TestCase;

import org.bouncycastle.math.raw.Nat;
import org.bouncycastle.math.raw.Nat192;
import org.bouncycastle.math.raw.Nat224;
import org.bouncycastle.math.raw.Nat256;

/**
 * Checks Nat192/Nat224/Nat256.square (both the plain and the offset variants) against
 * BigInteger, including inputs that triggered the carry propagation bug in the squaring
 * routines.
 */
public class NatSquareTest
    extends TestCase
{
    private static final SecureRandom RANDOM = new SecureRandom();

    private static final int OFFSET = 3;

    public void testNat192Square_CarryBug()
    {
        checkSquare_CarryBug(6, false);
    }

    public void testNat192SquareOffset_CarryBug()
    {
        checkSquare_CarryBug(6, true);
    }

    public void testNat224Square_CarryBug()
    {
        checkSquare_CarryBug(7, false);
    }

    public void testNat224SquareOffset_CarryBug()
    {
        checkSquare_CarryBug(7, true);
    }

    public void testNat256Square_CarryBug()
    {
        checkSquare_CarryBug(8, false);
    }

    public void testNat256SquareOffset_CarryBug()
    {
        checkSquare_CarryBug(8, true);
    }

    public void testSquare_Random()
    {
        int COUNT = 1000;

        for (int len = 6; len <= 8; ++len)
        {
            for (int i = 0; i < COUNT; ++i)
            {
                int[] x = Nat.create(len);
                for (int j = 0; j < len; ++j)
                {
                    x[j] = RANDOM.nextInt();
                }

                checkSquare(len, x, false);
                checkSquare(len, x, true);
            }

            int[] ones = Nat.create(len);
            for (int j = 0; j < len; ++j)
            {
                ones[j] = -1;
            }

            checkSquare(len, ones, false);
            checkSquare(len, ones, true);
        }
    }

    private void checkSquare_CarryBug(int len, boolean useOffset)
    {
        int COUNT = 100;

        for (int i = 0; i < COUNT; ++i)
        {
            int[] x = Nat.create(len);
            x[0] = RANDOM.nextInt() >>> 1;
            x[1] = -1;
            x[2] = -1;
            x[3] = -1 << 16;
            x[4] = -1;

            checkSquare(len, x, useOffset);
        }
    }

    private void checkSquare(int len, int[] x, boolean useOffset)
    {
        BigInteger X = Nat.toBigInteger(len, x);
        BigInteger R = X.multiply(X);

        int[] zz = Nat.create(len * 2);
        if (useOffset)
        {
            int[] xOff = Nat.create(OFFSET + len);
            System.arraycopy(x, 0, xOff, OFFSET, len);
            int[] zzOff = Nat.create(OFFSET + len * 2);
            square(len, xOff, OFFSET, zzOff, OFFSET);
            System.arraycopy(zzOff, OFFSET, zz, 0, len * 2);
        }
        else
        {
            square(len, x, zz);
        }

        assertEquals(R, Nat.toBigInteger(len * 2, zz));
    }

    private static void square(int len, int[] x, int[] zz)
    {
        switch (len)
        {
        case 6:
            Nat192.square(x, zz);
            break;
        case 7:
            Nat224.square(x, zz);
            break;
        case 8:
            Nat256.square(x, zz);
            break;
        default:
            throw new IllegalArgumentException("unsupported length: " + len);
        }
    }

    private static void square(int len, int[] x, int xOff, int[] zz, int zzOff)
    {
        switch (len)
        {
        case 6:
            Nat192.square(x, xOff, zz, zzOff);
            break;
        case 7:
            Nat224.square(x, xOff, zz, zzOff);
            break;
        case 8:
            Nat256.square(x, xOff, zz, zzOff);
            break;
        default:
            throw new IllegalArgumentException("unsupported length: " + len);
        }
    }
}
